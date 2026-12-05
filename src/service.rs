use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use parking_lot::RwLock;
use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use sing::tls::TlsServerAcceptor;
use sing::{ArcPacketConn, BoxStream, CancelToken, PacketBuf, Socksaddr};
use sing_quic::{QuicPacketSocket, quinn_server_config};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;

use crate::error::{
    HEALTH_CHECK_MAGIC_ADDRESS, ICMP_MAGIC_ADDRESS, TrustTunnelError, UDP_MAGIC_ADDRESS,
};
use crate::h3_tunnel::{accept_h3_connect, build_quic_transport_config, init_h3_server_conn};
use crate::icmp::IcmpConn;
use crate::packet::ServerUdpConn;
use crate::stream::H2BiStream;

#[async_trait]
pub trait TrustTunnelHandler: Send + Sync + 'static {
    async fn handle_tcp_connection(
        &self,
        stream: BoxStream,
        username: String,
        source: Socksaddr,
        destination: Socksaddr,
    );

    async fn handle_packet_connection(
        &self,
        conn: ArcPacketConn,
        first_packet: PacketBuf,
        username: String,
        source: Socksaddr,
        destination: Socksaddr,
    );
}

#[async_trait]
pub trait TrustTunnelIcmpHandler: Send + Sync + 'static {
    async fn handle_icmp_connection(
        &self,
        conn: IcmpConn,
        username: String,
        source: Socksaddr,
    );
}

pub struct ServiceOptions {
    pub handler: Arc<dyn TrustTunnelHandler>,
    pub icmp_handler: Option<Arc<dyn TrustTunnelIcmpHandler>>,
    pub quic_congestion_control: String,
}

pub struct Service {
    users: RwLock<HashMap<String, String>>,
    handler: Arc<dyn TrustTunnelHandler>,
    icmp_handler: Option<Arc<dyn TrustTunnelIcmpHandler>>,
    quic_congestion_control: String,
    cancel: CancelToken,
}

impl Service {
    pub fn new(options: ServiceOptions) -> Arc<Self> {
        Arc::new(Self {
            users: RwLock::new(HashMap::new()),
            handler: options.handler,
            icmp_handler: options.icmp_handler,
            quic_congestion_control: options.quic_congestion_control,
            cancel: CancelToken::new(),
        })
    }

    pub fn update_users(&self, users: &[(String, String)]) {
        let mut map = HashMap::with_capacity(users.len());
        for (u, p) in users {
            map.insert(u.clone(), p.clone());
        }
        *self.users.write() = map;
    }

    pub fn close(&self) {
        self.cancel.cancel();
    }

    pub async fn start_tcp(
        self: &Arc<Self>,
        listener: TcpListener,
        tls_config: Option<Arc<dyn TlsServerAcceptor>>,
    ) -> Result<(), TrustTunnelError> {
        loop {
            let accept_res = tokio::select! {
                _ = self.cancel.cancelled() => return Ok(()),
                res = listener.accept() => res,
            };
            let (tcp_stream, peer) = accept_res?;
            let remote = Socksaddr::from_socket_addr(peer);
            let svc = Arc::clone(self);
            let tls = tls_config.clone();

            tokio::spawn(async move {
                let io_stream: BoxStream = if let Some(tls_cfg) = tls {
                    let conn_tok = svc.cancel.child();
                    let Ok(tls_stream) = tls_cfg.accept(&conn_tok, Box::new(tcp_stream)).await
                    else {
                        return;
                    };
                    tls_stream
                } else {
                    Box::new(tcp_stream)
                };
                let _ = svc.serve_h2_connection(io_stream, remote).await;
            });
        }
    }

    pub async fn start_quic(
        self: &Arc<Self>,
        packet_conn: ArcPacketConn,
        quic_tls_config: rustls::ServerConfig,
    ) -> Result<(), TrustTunnelError> {
        let transport_cfg = build_quic_transport_config(&self.quic_congestion_control, true);
        let server_cfg = quinn_server_config(quic_tls_config, b"h3", transport_cfg)?;
        let qsock = QuicPacketSocket::new(&self.cancel, packet_conn, None, None, None);
        let endpoint = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(server_cfg),
            qsock,
            Arc::new(TokioRuntime),
        )?;

        loop {
            let incoming = tokio::select! {
                _ = self.cancel.cancelled() => {
                    endpoint.close(0u32.into(), b"shutdown");
                    return Ok(());
                }
                inc = endpoint.accept() => match inc {
                    Some(i) => i,
                    None => return Ok(()),
                },
            };

            let svc = Arc::clone(self);
            tokio::spawn(async move {
                if let Ok(qconn) = incoming.await {
                    let remote = Socksaddr::from_socket_addr(qconn.remote_address());
                    let _ = svc.serve_h3_connection(qconn, remote).await;
                }
            });
        }
    }

    pub async fn serve_h2_connection<S>(
        self: &Arc<Self>,
        io_stream: S,
        remote: Socksaddr,
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut h2_srv = h2::server::handshake(io_stream)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        loop {
            let next = tokio::select! {
                _ = self.cancel.cancelled() => return Ok(()),
                res = h2_srv.accept() => res,
            };
            let Some(Ok((req, mut respond))) = next else {
                break;
            };

            let method = req.method().as_str().to_string();
            let authority = req
                .uri()
                .authority()
                .map(|a| a.as_str().to_string())
                .or_else(|| {
                    req.headers()
                        .get(http::header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string())
                })
                .unwrap_or_default();
            // Prefer `Proxy-Authorization` per TrustTunnel PROTOCOL.md 9.1 (`0df3828`),
            // falling back to `Authorization` for v0.4.0-beta.1 clients.
            let auth_hdr = req
                .headers()
                .get(http::header::PROXY_AUTHORIZATION)
                .or_else(|| req.headers().get(http::header::AUTHORIZATION))
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());

            let Some(username) = self.verify_basic_auth(auth_hdr.as_deref()) else {
                let resp = http::Response::builder()
                    .status(http::StatusCode::FORBIDDEN)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
                continue;
            };

            if method != "CONNECT" {
                let resp = http::Response::builder()
                    .status(http::StatusCode::METHOD_NOT_ALLOWED)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
                continue;
            }

            if authority == HEALTH_CHECK_MAGIC_ADDRESS {
                let resp = http::Response::builder()
                    .status(http::StatusCode::OK)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
                continue;
            }

            if authority == ICMP_MAGIC_ADDRESS && self.icmp_handler.is_none() {
                let resp = http::Response::builder()
                    .status(http::StatusCode::NOT_IMPLEMENTED)
                    .body(())
                    .unwrap();
                let _ = respond.send_response(resp, true);
                continue;
            }

            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .body(())
                .unwrap();
            let Ok(send_stream) = respond.send_response(resp, false) else {
                continue;
            };
            let recv_stream = req.into_body();
            let bi: BoxStream = Box::new(H2BiStream::new(
                send_stream,
                recv_stream,
                Socksaddr::empty(),
                remote.clone(),
                None,
            ));

            let svc = Arc::clone(self);
            let peer_remote = remote.clone();
            tokio::spawn(async move {
                svc.dispatch_stream(bi, username, peer_remote, &authority)
                    .await;
            });
        }
        Ok(())
    }

    pub async fn serve_h3_connection(
        self: &Arc<Self>,
        conn: quinn::Connection,
        remote: Socksaddr,
    ) -> io::Result<()> {
        let _ctrl = init_h3_server_conn(&conn).await?;

        loop {
            let inc_opt = tokio::select! {
                _ = self.cancel.cancelled() => return Ok(()),
                res = accept_h3_connect(&conn, remote.clone()) => res?,
            };
            let Some(inc) = inc_opt else {
                break;
            };

            let auth_hdr = inc
                .header("proxy-authorization")
                .or_else(|| inc.header("authorization"))
                .map(|s| s.to_string());
            let Some(username) = self.verify_basic_auth(auth_hdr.as_deref()) else {
                let _ = inc.respond_status_and_close(403).await;
                continue;
            };
            if inc.method != "CONNECT" {
                let _ = inc.respond_status_and_close(405).await;
                continue;
            }
            let authority = inc.authority.clone();
            if authority == HEALTH_CHECK_MAGIC_ADDRESS {
                let _ = inc.respond_status_and_close(200).await;
                continue;
            }
            if authority == ICMP_MAGIC_ADDRESS && self.icmp_handler.is_none() {
                let _ = inc.respond_status_and_close(501).await;
                continue;
            }

            let Ok(bi_h3) = inc.respond_ok().await else {
                continue;
            };
            let bi: BoxStream = Box::new(bi_h3);
            let svc = Arc::clone(self);
            let peer_remote = remote.clone();
            tokio::spawn(async move {
                svc.dispatch_stream(bi, username, peer_remote, &authority)
                    .await;
            });
        }
        Ok(())
    }

    async fn dispatch_stream(
        &self,
        stream: BoxStream,
        username: String,
        source: Socksaddr,
        authority: &str,
    ) {
        match authority {
            UDP_MAGIC_ADDRESS => {
                let udp_conn: ArcPacketConn = Arc::new(ServerUdpConn::new(stream));
                let mut first_pkt = PacketBuf::new_packet();
                let Ok(dest) = udp_conn.read_packet(&mut first_pkt).await else {
                    let _ = udp_conn.close().await;
                    return;
                };
                self.handler
                    .handle_packet_connection(udp_conn, first_pkt, username, source, dest)
                    .await;
            }
            ICMP_MAGIC_ADDRESS => {
                if let Some(ref icmp_h) = self.icmp_handler {
                    icmp_h
                        .handle_icmp_connection(IcmpConn::new(stream), username, source)
                        .await;
                }
            }
            target => {
                let dest = Socksaddr::parse(target);
                self.handler
                    .handle_tcp_connection(stream, username, source, dest)
                    .await;
            }
        }
    }

    fn verify_basic_auth(&self, header: Option<&str>) -> Option<String> {
        let raw = header?;
        let b64 = raw
            .strip_prefix("Basic ")
            .or_else(|| raw.strip_prefix("basic "))?;
        let decoded = BASE64_STD.decode(b64.trim()).ok()?;
        let creds = std::str::from_utf8(&decoded).ok()?;
        let (username, password) = creds.split_once(':')?;
        let expected = self.users.read().get(username).cloned()?;
        if password == expected {
            Some(username.to_string())
        } else {
            None
        }
    }
}
