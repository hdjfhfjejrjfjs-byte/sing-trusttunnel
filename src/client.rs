use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use parking_lot::Mutex;
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use sing::tls::TlsClientConnector;
use sing::{ArcPacketConn, BoxStream, CancelToken, Dialer, Socksaddr};
use sing_quic::{QuicPacketSocket, quinn_client_config};
use tokio::sync::{Mutex as AsyncMutex, Notify};

use crate::error::{
    APP_NAME, DEFAULT_HEALTH_CHECK_TIMEOUT, HEALTH_CHECK_MAGIC_ADDRESS, ICMP_MAGIC_ADDRESS,
    TrustTunnelError, UDP_MAGIC_ADDRESS, VERSION, truncate_app_name,
};
use crate::h3_tunnel::{H3ClientSession, build_quic_transport_config};
use crate::icmp::IcmpConn;
use crate::packet::{ClientUdpConn, FqdnResolver};
use crate::stream::{CloseHook, H2BiStream};

#[derive(Debug, Clone)]
pub struct ClientUserAgents {
    pub app_name: String,
    pub tcp_user_agent: String,
    pub udp_user_agent: String,
    pub icmp_user_agent: String,
    pub health_check_user_agent: String,
}

impl ClientUserAgents {
    pub fn from_app_name(name: &str) -> Self {
        let app_name = truncate_app_name(if name.is_empty() { APP_NAME } else { name });
        let os = std::env::consts::OS;
        Self {
            tcp_user_agent: format!("{os} {app_name}/{VERSION}"),
            udp_user_agent: format!("{os} {UDP_MAGIC_ADDRESS}"),
            icmp_user_agent: format!("{os} {ICMP_MAGIC_ADDRESS}"),
            health_check_user_agent: os.to_string(),
            app_name,
        }
    }
}

impl Default for ClientUserAgents {
    fn default() -> Self {
        Self::from_app_name(APP_NAME)
    }
}

pub struct ClientOptions {
    pub detour: Arc<dyn Dialer>,
    pub server: Socksaddr,
    pub server_name: Option<String>,
    pub username: String,
    pub password: String,
    /// Optional `sing::tls::TlsClientConnector` for HTTP/2 over TLS (when `None` and `!quic`, uses plain H2c for testing).
    pub tls_config: Option<Arc<dyn TlsClientConnector>>,
    /// Required when `quic == true`: `rustls::ClientConfig` for HTTP/3 QUIC.
    pub quic_tls_config: Option<rustls::ClientConfig>,
    pub quic: bool,
    pub quic_congestion_control: String,
    pub health_check: bool,
    pub user_agents: ClientUserAgents,
    pub resolver: Option<Arc<dyn FqdnResolver>>,
}

enum ActiveSession {
    H2 {
        send_req: h2::client::SendRequest<Bytes>,
        abort_handle: tokio::task::AbortHandle,
    },
    H3 {
        session: Arc<H3ClientSession>,
        endpoint: Endpoint,
    },
}

struct ClientInner {
    detour: Arc<dyn Dialer>,
    server: Socksaddr,
    server_name: Option<String>,
    basic_auth: String,
    tls_config: Option<Arc<dyn TlsClientConnector>>,
    quic_tls_config: Option<rustls::ClientConfig>,
    quic: bool,
    quic_congestion_control: String,
    health_check_enabled: bool,
    user_agents: ClientUserAgents,
    resolver: Option<Arc<dyn FqdnResolver>>,

    cancel: CancelToken,
    dial_cancel: Mutex<CancelToken>,
    session_connect_lock: AsyncMutex<()>,
    active_session: Mutex<Option<ActiveSession>>,

    stream_count: AtomicUsize,
    keep_idle: AtomicBool,
    hc_started: AtomicBool,
    hc_postpone: Notify,
}

#[derive(Clone)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl Client {
    pub fn new(mut options: ClientOptions) -> Result<Self, TrustTunnelError> {
        options.user_agents.app_name = truncate_app_name(&options.user_agents.app_name);
        if options.quic {
            let Some(ref mut qtls) = options.quic_tls_config else {
                return Err(TrustTunnelError::Protocol(
                    "quic_tls_config is required when QUIC is enabled".to_string(),
                ));
            };
            if qtls.alpn_protocols.is_empty() {
                qtls.alpn_protocols.push(b"h3".to_vec());
            } else if !qtls.alpn_protocols.iter().any(|p| p.as_slice() == b"h3") {
                return Err(TrustTunnelError::Protocol("require alpn h3".to_string()));
            }
        } else if let Some(ref mut tls) = options.tls_config {
            let alpns = tls.alpn_protocols();
            if alpns.is_empty() {
                *tls = tls.with_alpn(vec![b"h2".to_vec()]);
            } else if !alpns.iter().any(|p| p.as_slice() == b"h2") {
                return Err(TrustTunnelError::Protocol("require alpn h2".to_string()));
            }
        }

        let creds = format!("{}:{}", options.username, options.password);
        let basic_auth = format!("Basic {}", BASE64_STD.encode(creds.as_bytes()));
        let cancel = CancelToken::new();
        let dial_cancel = cancel.child();

        let inner = Arc::new(ClientInner {
            detour: options.detour,
            server: options.server,
            server_name: options.server_name,
            basic_auth,
            tls_config: options.tls_config,
            quic_tls_config: options.quic_tls_config,
            quic: options.quic,
            quic_congestion_control: options.quic_congestion_control,
            health_check_enabled: options.health_check,
            user_agents: options.user_agents,
            resolver: options.resolver,
            cancel,
            dial_cancel: Mutex::new(dial_cancel),
            session_connect_lock: AsyncMutex::new(()),
            active_session: Mutex::new(None),
            stream_count: AtomicUsize::new(0),
            keep_idle: AtomicBool::new(false),
            hc_started: AtomicBool::new(false),
            hc_postpone: Notify::new(),
        });

        Ok(Self { inner })
    }

    pub async fn dial(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
        keep_session: bool,
    ) -> Result<BoxStream, TrustTunnelError> {
        self.open_stream(
            cancel,
            &destination.to_string(),
            &self.inner.user_agents.tcp_user_agent,
            keep_session,
        )
        .await
    }

    pub async fn listen_packet(
        &self,
        cancel: &CancelToken,
        keep_session: bool,
    ) -> Result<ArcPacketConn, TrustTunnelError> {
        let stream = self
            .open_stream(
                cancel,
                UDP_MAGIC_ADDRESS,
                &self.inner.user_agents.udp_user_agent,
                keep_session,
            )
            .await?;
        Ok(Arc::new(ClientUdpConn::new(
            stream,
            &self.inner.user_agents.app_name,
            self.inner.resolver.clone(),
        )))
    }

    pub async fn listen_icmp(
        &self,
        cancel: &CancelToken,
        keep_session: bool,
    ) -> Result<IcmpConn, TrustTunnelError> {
        let stream = self
            .open_stream(
                cancel,
                ICMP_MAGIC_ADDRESS,
                &self.inner.user_agents.icmp_user_agent,
                keep_session,
            )
            .await?;
        Ok(IcmpConn::new(stream))
    }

    pub async fn health_check(&self, cancel: &CancelToken) -> Result<(), TrustTunnelError> {
        let mut stream = self
            .open_stream(
                cancel,
                HEALTH_CHECK_MAGIC_ADDRESS,
                &self.inner.user_agents.health_check_user_agent,
                true,
            )
            .await?;
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut stream).await;
        Ok(())
    }

    pub fn set_keep_idle_connections(&self, keep: bool) {
        self.inner.keep_idle.store(keep, Ordering::SeqCst);
        if keep {
            self.start_health_check_loop();
        } else {
            self.inner.hc_started.store(false, Ordering::SeqCst);
            self.inner.hc_postpone.notify_waiters();
            self.close_idle_connections();
        }
    }

    pub fn close_idle_connections(&self) {
        if self.inner.stream_count.load(Ordering::SeqCst) == 0 {
            self.force_close_session();
        }
    }

    pub fn reset_connections(&self) {
        self.force_close_session();
        self.inner.hc_postpone.notify_waiters();
    }

    pub fn close(&self) {
        self.inner.hc_started.store(false, Ordering::SeqCst);
        self.inner.cancel.cancel();
        self.force_close_session();
        self.inner.hc_postpone.notify_waiters();
    }

    fn force_close_session(&self) {
        {
            let mut dc = self.inner.dial_cancel.lock();
            dc.cancel();
            *dc = self.inner.cancel.child();
        }
        if let Some(sess) = self.inner.active_session.lock().take() {
            match sess {
                ActiveSession::H2 { abort_handle, .. } => {
                    abort_handle.abort();
                }
                ActiveSession::H3 { session, endpoint } => {
                    session.close();
                    endpoint.close(0u32.into(), b"closed");
                }
            }
        }
    }

    fn start_health_check_loop(&self) {
        if !self.inner.health_check_enabled
            || self.inner.hc_started.swap(true, Ordering::SeqCst)
        {
            return;
        }
        let client = self.clone();
        tokio::spawn(async move {
            while client.inner.hc_started.load(Ordering::SeqCst)
                && !client.inner.cancel.is_cancelled()
            {
                let notified = client.inner.hc_postpone.notified();
                tokio::select! {
                    _ = client.inner.cancel.cancelled() => break,
                    _ = notified => continue,
                    _ = tokio::time::sleep(DEFAULT_HEALTH_CHECK_TIMEOUT) => {
                        if !client.inner.hc_started.load(Ordering::SeqCst) {
                            break;
                        }
                        let hc_cancel = client.inner.cancel.child();
                        let _ = tokio::time::timeout(
                            DEFAULT_HEALTH_CHECK_TIMEOUT,
                            client.health_check(&hc_cancel),
                        )
                        .await;
                    }
                }
            }
        });
    }

    async fn open_stream(
        &self,
        caller_cancel: &CancelToken,
        authority: &str,
        user_agent: &str,
        keep_session: bool,
    ) -> Result<BoxStream, TrustTunnelError> {
        self.inner.stream_count.fetch_add(1, Ordering::SeqCst);
        let client_for_hook = self.clone();
        let close_hook = CloseHook::new(move || {
            let prev = client_for_hook
                .inner
                .stream_count
                .fetch_sub(1, Ordering::SeqCst);
            if prev == 1
                && !keep_session
                && !client_for_hook.inner.keep_idle.load(Ordering::SeqCst)
            {
                client_for_hook.force_close_session();
            }
        });

        let result = if self.inner.quic {
            self.open_h3_stream(caller_cancel, authority, user_agent, close_hook.clone())
                .await
        } else {
            self.open_h2_stream(caller_cancel, authority, user_agent, close_hook.clone())
                .await
        };

        match result {
            Ok(stream) => {
                self.inner.hc_postpone.notify_waiters();
                Ok(stream)
            }
            Err(err) => {
                close_hook.fire();
                Err(err)
            }
        }
    }

    async fn open_h2_stream(
        &self,
        caller_cancel: &CancelToken,
        authority: &str,
        user_agent: &str,
        close_hook: CloseHook,
    ) -> Result<BoxStream, TrustTunnelError> {
        let send_req = self.ensure_h2_session(caller_cancel).await?;

        let send_ready = tokio::select! {
            _ = caller_cancel.cancelled() => {
                return Err(TrustTunnelError::Io(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
            }
            res = send_req.ready() => res,
        };

        let mut send_req = match send_ready {
            Ok(sr) => sr,
            Err(_) => {
                // Reconnect once if cached HTTP/2 connection went stale.
                *self.inner.active_session.lock() = None;
                let fresh = self.ensure_h2_session(caller_cancel).await?;
                fresh.ready().await.map_err(|e| {
                    TrustTunnelError::Protocol(format!("HTTP/2 connection not ready: {e}"))
                })?
            }
        };

        let mut builder = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(authority)
            .header("proxy-authorization", &self.inner.basic_auth);
        if !user_agent.is_empty() {
            builder = builder.header("user-agent", user_agent);
        }
        let req = builder
            .body(())
            .map_err(|e| TrustTunnelError::Protocol(e.to_string()))?;

        let (resp_fut, send_stream) = send_req
            .send_request(req, false)
            .map_err(|e| TrustTunnelError::Protocol(format!("HTTP/2 send_request: {e}")))?;

        let resp = tokio::select! {
            _ = caller_cancel.cancelled() => {
                return Err(TrustTunnelError::Io(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
            }
            res = resp_fut => res.map_err(|e| TrustTunnelError::Protocol(format!("HTTP/2 response: {e}")))?,
        };

        let status = resp.status().as_u16();
        if status != 200 {
            return Err(TrustTunnelError::UnexpectedStatus(status));
        }

        let recv_stream = resp.into_body();
        Ok(Box::new(H2BiStream::new(
            send_stream,
            recv_stream,
            Socksaddr::empty(),
            self.inner.server.clone(),
            Some(close_hook),
        )))
    }

    async fn ensure_h2_session(
        &self,
        caller_cancel: &CancelToken,
    ) -> Result<h2::client::SendRequest<Bytes>, TrustTunnelError> {
        if let Some(ActiveSession::H2 { ref send_req, .. }) = *self.inner.active_session.lock() {
            return Ok(send_req.clone());
        }

        let _guard = self.inner.session_connect_lock.lock().await;
        if let Some(ActiveSession::H2 { ref send_req, .. }) = *self.inner.active_session.lock() {
            return Ok(send_req.clone());
        }

        let dial_tok = self.inner.dial_cancel.lock().child();
        let tcp_stream = tokio::select! {
            _ = caller_cancel.cancelled() => {
                return Err(TrustTunnelError::Io(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
            }
            res = self.inner.detour.dial_stream(&dial_tok, &self.inner.server) => res?,
        };

        let transport_stream: BoxStream = if let Some(ref tls_cfg) = self.inner.tls_config {
            let tls_stream = tls_cfg.connect(&dial_tok, tcp_stream).await?;
            if let Some(neg_alpn) = tls_stream.connection_state().alpn_protocol
                && neg_alpn != b"h2"
            {
                return Err(TrustTunnelError::Protocol(format!(
                    "unexpected negotiated protocol: {}",
                    String::from_utf8_lossy(&neg_alpn)
                )));
            }
            tls_stream
        } else {
            tcp_stream
        };

        let (send_req, h2_conn) = h2::client::handshake(transport_stream)
            .await
            .map_err(|e| TrustTunnelError::Protocol(format!("HTTP/2 client handshake: {e}")))?;

        let inner_weak = Arc::downgrade(&self.inner);
        let join = tokio::spawn(async move {
            let _ = h2_conn.await;
            if let Some(inner) = inner_weak.upgrade() {
                let mut guard = inner.active_session.lock();
                if matches!(*guard, Some(ActiveSession::H2 { .. })) {
                    *guard = None;
                }
            }
        });

        let cloned = send_req.clone();
        *self.inner.active_session.lock() = Some(ActiveSession::H2 {
            send_req,
            abort_handle: join.abort_handle(),
        });
        Ok(cloned)
    }

    async fn open_h3_stream(
        &self,
        caller_cancel: &CancelToken,
        authority: &str,
        user_agent: &str,
        close_hook: CloseHook,
    ) -> Result<BoxStream, TrustTunnelError> {
        let session = self.ensure_h3_session(caller_cancel).await?;
        let bi = tokio::select! {
            _ = caller_cancel.cancelled() => {
                return Err(TrustTunnelError::Io(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
            }
            res = session.open_connect(authority, &self.inner.basic_auth, user_agent, Some(close_hook)) => res?,
        };
        Ok(Box::new(bi))
    }

    async fn ensure_h3_session(
        &self,
        caller_cancel: &CancelToken,
    ) -> Result<Arc<H3ClientSession>, TrustTunnelError> {
        if let Some(ActiveSession::H3 { ref session, .. }) = *self.inner.active_session.lock()
            && !session.is_closed()
        {
            return Ok(Arc::clone(session));
        }

        let _guard = self.inner.session_connect_lock.lock().await;
        if let Some(ActiveSession::H3 { ref session, .. }) = *self.inner.active_session.lock()
            && !session.is_closed()
        {
            return Ok(Arc::clone(session));
        }

        let dial_tok = self.inner.dial_cancel.lock().child();
        let pkt_conn = tokio::select! {
            _ = caller_cancel.cancelled() => {
                return Err(TrustTunnelError::Io(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
            }
            res = self.inner.detour.listen_packet(&dial_tok, &self.inner.server) => res?,
        };

        let qsock = QuicPacketSocket::new(
            &dial_tok,
            pkt_conn,
            Some(self.inner.server.clone()),
            None,
            None,
        );

        let transport_cfg = build_quic_transport_config(&self.inner.quic_congestion_control, false);
        let qtls = self
            .inner
            .quic_tls_config
            .clone()
            .ok_or_else(|| TrustTunnelError::Protocol("missing quic_tls_config".to_string()))?;
        let client_cfg = quinn_client_config(qtls, b"h3", transport_cfg)?;

        let mut endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            qsock,
            Arc::new(TokioRuntime),
        )?;
        endpoint.set_default_client_config(client_cfg);

        let remote_sa = self
            .inner
            .server
            .socket_addr()
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 443));
        let server_name = self
            .inner
            .server_name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.inner.server.host_str().to_string());

        let connecting = endpoint
            .connect(remote_sa, &server_name)
            .map_err(|e| TrustTunnelError::Protocol(format!("QUIC connect error: {e}")))?;

        let qconn = tokio::select! {
            _ = caller_cancel.cancelled() => {
                return Err(TrustTunnelError::Io(io::Error::new(io::ErrorKind::Interrupted, "cancelled")));
            }
            res = connecting => res.map_err(|e| TrustTunnelError::Protocol(format!("QUIC handshake failed: {e}")))?,
        };

        let session = H3ClientSession::new(qconn, self.inner.server.clone()).await?;
        *self.inner.active_session.lock() = Some(ActiveSession::H3 {
            session: Arc::clone(&session),
            endpoint,
        });
        Ok(session)
    }
}

#[async_trait]
impl Dialer for Client {
    async fn dial_stream(
        &self,
        cancel: &CancelToken,
        destination: &Socksaddr,
    ) -> io::Result<BoxStream> {
        self.dial(cancel, destination, false)
            .await
            .map_err(io::Error::from)
    }

    async fn listen_packet(
        &self,
        cancel: &CancelToken,
        _destination: &Socksaddr,
    ) -> io::Result<ArcPacketConn> {
        self.listen_packet(cancel, false)
            .await
            .map_err(io::Error::from)
    }
}
