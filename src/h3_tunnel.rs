use std::io;
use std::sync::Arc;

use sing::Socksaddr;
use sing_quic::CongestionName;
use sing_quic::codec::{append_varint, read_varint_async};
use sing_quic::h3_lite::{
    H3_FRAME_HEADERS, open_h3_control_stream, qpack_decode_field_section,
    qpack_encode_field_section, spawn_h3_uni_drain,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;

use crate::error::{
    DEFAULT_QUIC_MAX_IDLE_TIMEOUT, DEFAULT_QUIC_STREAM_RECEIVE_WINDOW, TrustTunnelError,
};
use crate::stream::{CloseHook, H3BiStream};

pub fn build_quic_transport_config(congestion_control: &str, is_server: bool) -> Arc<quinn::TransportConfig> {
    let mut cfg = quinn::TransportConfig::default();
    if let Ok(idle) = DEFAULT_QUIC_MAX_IDLE_TIMEOUT.try_into() {
        cfg.max_idle_timeout(Some(idle));
    }
    if !is_server {
        cfg.stream_receive_window(quinn::VarInt::from_u32(DEFAULT_QUIC_STREAM_RECEIVE_WINDOW));
    } else if let Ok(max_bi) = quinn::VarInt::from_u64(1_048_576) {
        cfg.max_concurrent_bidi_streams(max_bi);
    }

    let cc = match congestion_control.trim().to_ascii_lowercase().as_str() {
        "cubic" => CongestionName::Cubic,
        "reno" | "new_reno" | "newreno" => CongestionName::NewReno,
        _ => CongestionName::Bbr,
    };
    cc.apply(&mut cfg);
    Arc::new(cfg)
}

pub struct H3ClientSession {
    conn: quinn::Connection,
    _ctrl: AsyncMutex<quinn::SendStream>,
    remote: Socksaddr,
}

impl H3ClientSession {
    pub async fn new(conn: quinn::Connection, remote: Socksaddr) -> io::Result<Arc<Self>> {
        let ctrl = open_h3_control_stream(&conn).await?;
        spawn_h3_uni_drain(conn.clone());
        Ok(Arc::new(Self {
            conn,
            _ctrl: AsyncMutex::new(ctrl),
            remote,
        }))
    }

    pub fn is_closed(&self) -> bool {
        self.conn.close_reason().is_some()
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"closed");
    }

    pub async fn open_connect(
        &self,
        authority: &str,
        basic_auth: &str,
        user_agent: &str,
        close_hook: Option<CloseHook>,
    ) -> Result<H3BiStream, TrustTunnelError> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| TrustTunnelError::Io(io::Error::new(io::ErrorKind::ConnectionAborted, e)))?;

        let mut fields = vec![
            (":method".to_string(), "CONNECT".to_string()),
            (":authority".to_string(), authority.to_string()),
            ("authorization".to_string(), basic_auth.to_string()),
        ];
        if !user_agent.is_empty() {
            fields.push(("user-agent".to_string(), user_agent.to_string()));
        }

        write_headers_frame(&mut send, &fields).await?;
        let status = read_response_status(&mut recv).await?;
        if status != 200 {
            let _ = send.finish();
            return Err(TrustTunnelError::UnexpectedStatus(status));
        }

        Ok(H3BiStream::new(
            send,
            recv,
            Socksaddr::empty(),
            self.remote.clone(),
            close_hook,
        ))
    }
}

pub struct H3IncomingConnect {
    pub method: String,
    pub authority: String,
    pub headers: Vec<(String, String)>,
    pub remote: Socksaddr,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl H3IncomingConnect {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub async fn respond_ok(mut self) -> io::Result<H3BiStream> {
        let fields = vec![(":status".to_string(), "200".to_string())];
        write_headers_frame(&mut self.send, &fields).await?;
        Ok(H3BiStream::new(
            self.send,
            self.recv,
            Socksaddr::empty(),
            self.remote,
            None,
        ))
    }

    pub async fn respond_status_and_close(mut self, status: u16) -> io::Result<()> {
        let fields = vec![(":status".to_string(), status.to_string())];
        write_headers_frame(&mut self.send, &fields).await?;
        let _ = self.send.finish();
        Ok(())
    }
}

pub async fn init_h3_server_conn(conn: &quinn::Connection) -> io::Result<quinn::SendStream> {
    let ctrl = open_h3_control_stream(conn).await?;
    spawn_h3_uni_drain(conn.clone());
    Ok(ctrl)
}

pub async fn accept_h3_connect(
    conn: &quinn::Connection,
    remote: Socksaddr,
) -> io::Result<Option<H3IncomingConnect>> {
    let (send, mut recv) = match conn.accept_bi().await {
        Ok(pair) => pair,
        Err(quinn::ConnectionError::ApplicationClosed(_))
        | Err(quinn::ConnectionError::LocallyClosed) => return Ok(None),
        Err(e) => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, e)),
    };

    loop {
        let ft = read_varint_async(&mut recv).await?;
        let flen = read_varint_async(&mut recv).await? as usize;
        if flen > 65536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "H3 request headers too large",
            ));
        }
        let mut buf = vec![0u8; flen];
        AsyncReadExt::read_exact(&mut recv, &mut buf).await?;
        if ft == H3_FRAME_HEADERS {
            let mut method = String::new();
            let mut authority = String::new();
            let mut headers = Vec::new();
            for (k, v) in qpack_decode_field_section(&buf)? {
                match k.as_str() {
                    ":method" => method = v,
                    ":authority" => authority = v,
                    ":scheme" | ":path" => {}
                    _ => headers.push((k, v)),
                }
            }
            return Ok(Some(H3IncomingConnect {
                method,
                authority,
                headers,
                remote,
                send,
                recv,
            }));
        }
    }
}

async fn write_headers_frame(
    send: &mut quinn::SendStream,
    fields: &[(String, String)],
) -> io::Result<()> {
    let qpack = qpack_encode_field_section(fields);
    let mut wire = Vec::with_capacity(16 + qpack.len());
    append_varint(&mut wire, H3_FRAME_HEADERS)?;
    append_varint(&mut wire, qpack.len() as u64)?;
    wire.extend_from_slice(&qpack);
    AsyncWriteExt::write_all(send, &wire).await
}

async fn read_response_status(recv: &mut quinn::RecvStream) -> io::Result<u16> {
    loop {
        let ft = read_varint_async(recv).await?;
        let flen = read_varint_async(recv).await? as usize;
        if flen > 65536 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "H3 response frame too large",
            ));
        }
        let mut buf = vec![0u8; flen];
        AsyncReadExt::read_exact(recv, &mut buf).await?;
        if ft == H3_FRAME_HEADERS {
            let mut status = 0u16;
            for (k, v) in qpack_decode_field_section(&buf)? {
                if k == ":status" {
                    status = v.parse::<u16>().unwrap_or(0);
                }
            }
            if (100..200).contains(&status) {
                continue;
            }
            return Ok(status);
        }
    }
}
