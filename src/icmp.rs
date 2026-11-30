use std::io;
use std::net::IpAddr;

use sing::BoxStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex as AsyncMutex;

use crate::error::{build_padding_ip, parse_16_bytes_ip};

pub const PING_REQUEST_LEN: usize = 2 + 16 + 2 + 1 + 2;
pub const PING_RESPONSE_LEN: usize = 2 + 16 + 1 + 1 + 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingRequest {
    pub id: u16,
    pub destination: IpAddr,
    pub sequence_number: u16,
    pub ttl: u8,
    pub size: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PingResponse {
    pub id: u16,
    pub source_address: IpAddr,
    pub icmp_type: u8,
    pub code: u8,
    pub sequence_number: u16,
}

pub struct IcmpConn {
    reader: AsyncMutex<ReadHalf<BoxStream>>,
    writer: AsyncMutex<WriteHalf<BoxStream>>,
}

impl IcmpConn {
    pub fn new(stream: BoxStream) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: AsyncMutex::new(reader),
            writer: AsyncMutex::new(writer),
        }
    }

    pub async fn write_ping(&self, req: PingRequest) -> io::Result<()> {
        let mut buf = [0u8; PING_REQUEST_LEN];
        buf[0..2].copy_from_slice(&req.id.to_be_bytes());
        buf[2..18].copy_from_slice(&build_padding_ip(req.destination));
        buf[18..20].copy_from_slice(&req.sequence_number.to_be_bytes());
        buf[20] = req.ttl;
        buf[21..23].copy_from_slice(&req.size.to_be_bytes());

        let mut writer = self.writer.lock().await;
        writer.write_all(&buf).await?;
        writer.flush().await
    }

    pub async fn read_ping(&self) -> io::Result<PingResponse> {
        let mut buf = [0u8; PING_RESPONSE_LEN];
        let mut reader = self.reader.lock().await;
        reader.read_exact(&mut buf).await?;

        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let mut src_ip = [0u8; 16];
        src_ip.copy_from_slice(&buf[2..18]);
        let source_address = parse_16_bytes_ip(src_ip);
        let icmp_type = buf[18];
        let code = buf[19];
        let sequence_number = u16::from_be_bytes([buf[20], buf[21]]);

        Ok(PingResponse {
            id,
            source_address,
            icmp_type,
            code,
            sequence_number,
        })
    }

    pub async fn read_ping_request(&self) -> io::Result<PingRequest> {
        let mut buf = [0u8; PING_REQUEST_LEN];
        let mut reader = self.reader.lock().await;
        reader.read_exact(&mut buf).await?;

        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let mut dst_ip = [0u8; 16];
        dst_ip.copy_from_slice(&buf[2..18]);
        let destination = parse_16_bytes_ip(dst_ip);
        let sequence_number = u16::from_be_bytes([buf[18], buf[19]]);
        let ttl = buf[20];
        let size = u16::from_be_bytes([buf[21], buf[22]]);

        Ok(PingRequest {
            id,
            destination,
            sequence_number,
            ttl,
            size,
        })
    }

    pub async fn write_ping_response(&self, resp: PingResponse) -> io::Result<()> {
        let mut buf = [0u8; PING_RESPONSE_LEN];
        buf[0..2].copy_from_slice(&resp.id.to_be_bytes());
        buf[2..18].copy_from_slice(&build_padding_ip(resp.source_address));
        buf[18] = resp.icmp_type;
        buf[19] = resp.code;
        buf[20..22].copy_from_slice(&resp.sequence_number.to_be_bytes());

        let mut writer = self.writer.lock().await;
        writer.write_all(&buf).await?;
        writer.flush().await
    }

    pub async fn close(&self) -> io::Result<()> {
        let mut writer = self.writer.lock().await;
        writer.shutdown().await
    }
}
