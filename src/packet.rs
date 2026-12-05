use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use parking_lot::Mutex;
use sing::{AsyncPacketConn, BoxStream, PacketBuf, Socksaddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;

use crate::error::{build_padding_ip, parse_16_bytes_ip, truncate_app_name};

pub const PACKET_ADDR_PORT_LEN: usize = 16 + 2;
pub const PACKET_LENGTH_LEN: usize = 4;
pub const PACKET_APP_NAME_LEN_LEN: usize = 1;
pub const CLIENT_PACKET_HEADER_BASE_LEN: usize =
    PACKET_LENGTH_LEN + PACKET_ADDR_PORT_LEN + PACKET_ADDR_PORT_LEN + PACKET_APP_NAME_LEN_LEN;
pub const SERVER_PACKET_HEADER_FIXED_LEN: usize =
    PACKET_LENGTH_LEN + PACKET_ADDR_PORT_LEN + PACKET_ADDR_PORT_LEN;

#[async_trait]
pub trait FqdnResolver: Send + Sync + 'static {
    async fn resolve_fqdn(&self, fqdn: &str) -> io::Result<IpAddr>;
}

pub struct ClientUdpConn {
    reader: AsyncMutex<ReadHalf<BoxStream>>,
    writer: AsyncMutex<WriteHalf<BoxStream>>,
    app_name: String,
    resolver: Option<Arc<dyn FqdnResolver>>,
}

impl ClientUdpConn {
    pub fn new(
        stream: BoxStream,
        app_name: &str,
        resolver: Option<Arc<dyn FqdnResolver>>,
    ) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: AsyncMutex::new(reader),
            writer: AsyncMutex::new(writer),
            app_name: truncate_app_name(app_name),
            resolver,
        }
    }
}

#[async_trait]
impl AsyncPacketConn for ClientUdpConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut reader = self.reader.lock().await;
        let mut hdr = [0u8; SERVER_PACKET_HEADER_FIXED_LEN];
        reader.read_exact(&mut hdr).await?;

        let length = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        if length < PACKET_ADDR_PORT_LEN * 2 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid udp length: {length}"),
            ));
        }

        let mut src_ip_bytes = [0u8; 16];
        src_ip_bytes.copy_from_slice(&hdr[4..20]);
        let src_ip = parse_16_bytes_ip(src_ip_bytes);
        let src_port = u16::from_be_bytes([hdr[20], hdr[21]]);
        // bytes 22..40 are local destination address:port (skipped per TrustTunnel spec)

        let payload_len = length - PACKET_ADDR_PORT_LEN * 2;
        if buf.free_len() < payload_len {
            let extra = payload_len - buf.free_len();
            buf.ensure_headroom(0, extra);
            let reclaim = extra.min(buf.rear_reserved());
            if reclaim > 0 {
                buf.over_cap(reclaim);
            }
        }
        reader
            .read_exact(&mut buf.free_bytes_mut()[..payload_len])
            .await?;
        buf.advance_end(payload_len);

        Ok(Socksaddr::from_ip(src_ip, src_port))
    }

    async fn write_packet(&self, mut packet: PacketBuf, destination: &Socksaddr) -> io::Result<()> {
        let dst_ip = if let Some(ip) = destination.ip() {
            ip
        } else if let Some(fqdn) = destination.fqdn() {
            let resolver = self.resolver.as_ref().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "write to FQDN without resolver",
                )
            })?;
            resolver.resolve_fqdn(fqdn).await?
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid UDP destination",
            ));
        };

        let app_bytes = self.app_name.as_bytes();
        let hdr_len = CLIENT_PACKET_HEADER_BASE_LEN + app_bytes.len();
        let payload_len = packet.len();
        let length_field = (PACKET_ADDR_PORT_LEN * 2 + 1 + app_bytes.len() + payload_len) as u32;
        let dst_ip_padded = build_padding_ip(dst_ip);

        packet.ensure_headroom(hdr_len, 0);
        let hdr = packet.extend_header(hdr_len);
        hdr[0..4].copy_from_slice(&length_field.to_be_bytes());
        hdr[4..22].fill(0); // source address:port (18 zero bytes)
        hdr[22..38].copy_from_slice(&dst_ip_padded);
        hdr[38..40].copy_from_slice(&destination.port.to_be_bytes());
        hdr[40] = app_bytes.len() as u8;
        hdr[41..41 + app_bytes.len()].copy_from_slice(app_bytes);

        let mut writer = self.writer.lock().await;
        writer.write_all(packet.bytes()).await?;
        writer.flush().await
    }

    fn front_headroom(&self) -> usize {
        CLIENT_PACKET_HEADER_BASE_LEN + self.app_name.len()
    }

    async fn close(&self) -> io::Result<()> {
        let mut writer = self.writer.lock().await;
        writer.shutdown().await
    }
}

pub struct ServerUdpConn {
    reader: AsyncMutex<ReadHalf<BoxStream>>,
    writer: AsyncMutex<WriteHalf<BoxStream>>,
    sources: Mutex<ServerClientSources>,
}

#[derive(Default)]
struct ServerClientSources {
    by_destination: HashMap<SocketAddr, ([u8; 16], u16)>,
    last_source: ([u8; 16], u16),
}

impl ServerUdpConn {
    pub fn new(stream: BoxStream) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: AsyncMutex::new(reader),
            writer: AsyncMutex::new(writer),
            sources: Mutex::new(ServerClientSources::default()),
        }
    }

    fn record_client_source(&self, dst: SocketAddr, client_src: ([u8; 16], u16)) {
        let mut guard = self.sources.lock();
        guard.by_destination.insert(dst, client_src);
        guard.last_source = client_src;
    }

    fn lookup_client_source(&self, dst: SocketAddr) -> ([u8; 16], u16) {
        let guard = self.sources.lock();
        guard
            .by_destination
            .get(&dst)
            .copied()
            .unwrap_or(guard.last_source)
    }
}

#[async_trait]
impl AsyncPacketConn for ServerUdpConn {
    async fn read_packet(&self, buf: &mut PacketBuf) -> io::Result<Socksaddr> {
        let mut reader = self.reader.lock().await;
        let mut hdr = [0u8; CLIENT_PACKET_HEADER_BASE_LEN];
        reader.read_exact(&mut hdr).await?;

        let length = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
        let mut client_src_ip = [0u8; 16];
        client_src_ip.copy_from_slice(&hdr[4..20]);
        let client_src_port = u16::from_be_bytes([hdr[20], hdr[21]]);
        let mut dst_ip_bytes = [0u8; 16];
        dst_ip_bytes.copy_from_slice(&hdr[22..38]);
        let dst_ip = parse_16_bytes_ip(dst_ip_bytes);
        let dst_port = u16::from_be_bytes([hdr[38], hdr[39]]);
        self.record_client_source(
            SocketAddr::new(dst_ip, dst_port),
            (client_src_ip, client_src_port),
        );
        let app_name_len = usize::from(hdr[40]);

        if app_name_len > 0 {
            let mut skip = [0u8; 255];
            reader.read_exact(&mut skip[..app_name_len]).await?;
        }

        let meta_len = PACKET_ADDR_PORT_LEN * 2 + 1 + app_name_len;
        if length < meta_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid udp length: {length}"),
            ));
        }
        let payload_len = length - meta_len;
        if buf.free_len() < payload_len {
            let extra = payload_len - buf.free_len();
            buf.ensure_headroom(0, extra);
            let reclaim = extra.min(buf.rear_reserved());
            if reclaim > 0 {
                buf.over_cap(reclaim);
            }
        }
        reader
            .read_exact(&mut buf.free_bytes_mut()[..payload_len])
            .await?;
        buf.advance_end(payload_len);

        Ok(Socksaddr::from_ip(dst_ip, dst_port))
    }

    async fn write_packet(&self, mut packet: PacketBuf, source: &Socksaddr) -> io::Result<()> {
        let src_ip = source.ip().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "server UDP only supports IP")
        })?;
        let payload_len = packet.len();
        let length_field = (PACKET_ADDR_PORT_LEN * 2 + payload_len) as u32;
        let src_ip_padded = build_padding_ip(src_ip);
        let (client_dst_ip, client_dst_port) =
            self.lookup_client_source(SocketAddr::new(src_ip, source.port));

        packet.ensure_headroom(SERVER_PACKET_HEADER_FIXED_LEN, 0);
        let hdr = packet.extend_header(SERVER_PACKET_HEADER_FIXED_LEN);
        hdr[0..4].copy_from_slice(&length_field.to_be_bytes());
        hdr[4..20].copy_from_slice(&src_ip_padded);
        hdr[20..22].copy_from_slice(&source.port.to_be_bytes());
        hdr[22..38].copy_from_slice(&client_dst_ip);
        hdr[38..40].copy_from_slice(&client_dst_port.to_be_bytes());

        let mut writer = self.writer.lock().await;
        writer.write_all(packet.bytes()).await?;
        writer.flush().await
    }

    fn front_headroom(&self) -> usize {
        SERVER_PACKET_HEADER_FIXED_LEN
    }

    async fn close(&self) -> io::Result<()> {
        let mut writer = self.writer.lock().await;
        writer.shutdown().await
    }
}
