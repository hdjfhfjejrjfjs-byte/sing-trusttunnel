use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use thiserror::Error;

pub const VERSION: &str = "v0.4.0-beta.1";
pub const UDP_MAGIC_ADDRESS: &str = "_udp2";
pub const ICMP_MAGIC_ADDRESS: &str = "_icmp";
pub const HEALTH_CHECK_MAGIC_ADDRESS: &str = "_check";
pub const APP_NAME: &str = "sing-trusttunnel";

pub const DEFAULT_QUIC_STREAM_RECEIVE_WINDOW: u32 = 131_072;
pub const DEFAULT_HEALTH_CHECK_TIMEOUT: Duration = Duration::from_secs(7);
pub const DEFAULT_SESSION_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(74);

#[derive(Debug, Error)]
pub enum TrustTunnelError {
    #[error("trusttunnel: {0}")]
    Protocol(String),

    #[error("trusttunnel: unexpected HTTP status {0}")]
    UnexpectedStatus(u16),

    #[error("trusttunnel: {0}")]
    Url(String),

    #[error("trusttunnel: io error: {0}")]
    Io(#[from] io::Error),
}

impl From<TrustTunnelError> for io::Error {
    fn from(value: TrustTunnelError) -> Self {
        match value {
            TrustTunnelError::Io(e) => e,
            other => io::Error::other(other.to_string()),
        }
    }
}

#[inline]
pub fn parse_16_bytes_ip(buf: [u8; 16]) -> IpAddr {
    let is_zero_prefix = buf[..12] == [0u8; 12];
    let is_v6_loopback = buf[12..16] == [0, 0, 0, 1];
    if is_zero_prefix && !is_v6_loopback {
        IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]))
    } else {
        IpAddr::V6(Ipv6Addr::from(buf))
    }
}

#[inline]
pub fn build_padding_ip(addr: IpAddr) -> [u8; 16] {
    match addr {
        IpAddr::V6(v6) => v6.octets(),
        IpAddr::V4(v4) => {
            let mut out = [0u8; 16];
            out[12..16].copy_from_slice(&v4.octets());
            out
        }
    }
}

#[inline]
pub fn truncate_app_name(name: &str) -> String {
    if name.len() <= u8::MAX as usize {
        return name.to_string();
    }
    let mut end = u8::MAX as usize;
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].to_string()
}
