use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sing::Socksaddr;

use crate::error::TrustTunnelError;

pub const SCHEMA: &str = "tt";
pub const VERSION_0: u8 = 0;
pub const VERSION_1: u8 = 1;
pub const VERSION_2: u8 = 2;

pub const TAG_VERSION: u64 = 0x00;
pub const TAG_HOSTNAME: u64 = 0x01;
pub const TAG_ADDRESSES: u64 = 0x02;
pub const TAG_CUSTOM_SNI: u64 = 0x03;
pub const TAG_HAS_IPV6: u64 = 0x04;
pub const TAG_USERNAME: u64 = 0x05;
pub const TAG_PASSWORD: u64 = 0x06;
pub const TAG_SKIP_VERIFICATION: u64 = 0x07;
pub const TAG_CERTIFICATE: u64 = 0x08;
pub const TAG_UPSTREAM_PROTOCOL: u64 = 0x09;
pub const TAG_ANTI_DPI: u64 = 0x0A;
pub const TAG_CLIENT_RANDOM_PREFIX: u64 = 0x0B;
pub const TAG_NAME: u64 = 0x0C;
pub const TAG_DNS_UPSTREAMS: u64 = 0x0D;
pub const TAG_SUBSCRIPTION_URL: u64 = 0x0E;
pub const TAG_CLIENT_RANDOM_AUTH_KEY: u64 = 0x0F;
pub const TAG_TLS_PROFILE: u64 = 0x10;

const MAX_VARINT_1: u64 = 63;
const MAX_VARINT_2: u64 = 16_383;
const MAX_VARINT_4: u64 = 1_073_741_823;
const MAX_VARINT_8: u64 = 4_611_686_018_427_387_903;
const MAX_RANDOM_PREFIX_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum UpstreamProtocol {
    #[default]
    Http2 = 0x01,
    Http3 = 0x02,
}

impl UpstreamProtocol {
    pub fn from_u8(v: u8) -> Result<Self, TrustTunnelError> {
        match v {
            0x01 => Ok(Self::Http2),
            0x02 => Ok(Self::Http3),
            other => Err(TrustTunnelError::Url(format!(
                "invalid upstream protocol: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TlsProfile {
    Chrome = 0x00,
    ChromeCanary = 0x01,
    Safari = 0x02,
    Firefox = 0x03,
    OkHttp = 0x04,
    OpenSsl = 0x05,
    BoringSsl = 0x06,
}

impl TlsProfile {
    pub fn from_u8(v: u8) -> Result<Self, TrustTunnelError> {
        match v {
            0x00 => Ok(Self::Chrome),
            0x01 => Ok(Self::ChromeCanary),
            0x02 => Ok(Self::Safari),
            0x03 => Ok(Self::Firefox),
            0x04 => Ok(Self::OkHttp),
            0x05 => Ok(Self::OpenSsl),
            0x06 => Ok(Self::BoringSsl),
            other => Err(TrustTunnelError::Url(format!(
                "invalid TLS profile: {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientRandomPrefix {
    pub prefix: Vec<u8>,
    pub mask: Vec<u8>,
}

impl ClientRandomPrefix {
    pub fn parse(raw: &str) -> Result<Self, TrustTunnelError> {
        if let Some((prefix_hex, mask_hex)) = raw.split_once('/') {
            let prefix = decode_random_prefix_hex(prefix_hex)?;
            if mask_hex.is_empty() {
                return Err(TrustTunnelError::Url(
                    "client random prefix mask can't be empty".to_string(),
                ));
            }
            let mask = decode_random_prefix_hex(mask_hex)?;
            Ok(Self { prefix, mask })
        } else {
            let prefix = decode_random_prefix_hex(raw)?;
            Ok(Self {
                prefix,
                mask: Vec::new(),
            })
        }
    }

    pub fn is_empty(&self) -> bool {
        self.prefix.is_empty() && self.mask.is_empty()
    }
}

impl std::fmt::Display for ClientRandomPrefix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", hex::encode(&self.prefix))?;
        if !self.mask.is_empty() {
            write!(f, "/{}", hex::encode(&self.mask))?;
        }
        Ok(())
    }
}

fn decode_random_prefix_hex(s: &str) -> Result<Vec<u8>, TrustTunnelError> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    let val = hex::decode(s)
        .map_err(|e| TrustTunnelError::Url(format!("invalid client random hex: {e}")))?;
    if val.len() > MAX_RANDOM_PREFIX_LEN {
        return Err(TrustTunnelError::Url("invalid length".to_string()));
    }
    Ok(val)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustTunnelUrl {
    pub version: u8,
    pub hostname: String,
    pub addresses: Vec<Socksaddr>,
    pub custom_sni: String,
    pub username: String,
    pub password: String,
    pub skip_verification: bool,
    pub certificate: Vec<u8>,
    pub upstream_protocol: UpstreamProtocol,
    pub anti_dpi: bool,
    pub client_random_prefix: ClientRandomPrefix,
    pub name: String,
    pub dns_upstreams: Vec<String>,
    pub subscription_url: String,
    pub client_random_auth_key: Vec<u8>,
    pub tls_profile: Option<TlsProfile>,
}

impl Default for TrustTunnelUrl {
    fn default() -> Self {
        Self {
            version: VERSION_1,
            hostname: String::new(),
            addresses: Vec::new(),
            custom_sni: String::new(),
            username: String::new(),
            password: String::new(),
            skip_verification: false,
            certificate: Vec::new(),
            upstream_protocol: UpstreamProtocol::Http2,
            anti_dpi: false,
            client_random_prefix: ClientRandomPrefix::default(),
            name: String::new(),
            dns_upstreams: Vec::new(),
            subscription_url: String::new(),
            client_random_auth_key: Vec::new(),
            tls_profile: None,
        }
    }
}

pub fn is_valid_version(version: u8) -> bool {
    matches!(version, VERSION_0 | VERSION_1 | VERSION_2)
}

impl TrustTunnelUrl {
    pub fn parse(link: &str) -> Result<Self, TrustTunnelError> {
        let rest = link
            .strip_prefix("tt://")
            .ok_or_else(|| TrustTunnelError::Url("schema is not tt".to_string()))?;
        let b64 = rest.strip_prefix('?').unwrap_or(rest);
        let raw = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| TrustTunnelError::Url(e.to_string()))?;

        let mut url = Self {
            version: 0,
            upstream_protocol: UpstreamProtocol::Http2,
            ..Self::default()
        };

        let mut pos = 0usize;
        while pos < raw.len() {
            let tag = read_varint(&raw, &mut pos)?;
            parse_tag(&raw, &mut pos, &mut url, tag)?;
        }
        url.require_valid()?;
        Ok(url)
    }

    pub fn build(&self) -> Result<String, TrustTunnelError> {
        self.require_valid()?;
        let mut out = Vec::with_capacity(128);
        let ver = self.version.max(self.lowest_version());
        write_tlv_byte(&mut out, TAG_VERSION, ver)?;

        if !self.hostname.is_empty() {
            write_tlv_bytes(&mut out, TAG_HOSTNAME, self.hostname.as_bytes())?;
        }
        for addr in &self.addresses {
            let s = addr.to_string();
            write_tlv_bytes(&mut out, TAG_ADDRESSES, s.as_bytes())?;
        }
        if !self.custom_sni.is_empty() {
            write_tlv_bytes(&mut out, TAG_CUSTOM_SNI, self.custom_sni.as_bytes())?;
        }
        if !self.username.is_empty() {
            write_tlv_bytes(&mut out, TAG_USERNAME, self.username.as_bytes())?;
        }
        if !self.password.is_empty() {
            write_tlv_bytes(&mut out, TAG_PASSWORD, self.password.as_bytes())?;
        }
        if !self.client_random_prefix.is_empty() {
            let s = self.client_random_prefix.to_string();
            write_tlv_bytes(&mut out, TAG_CLIENT_RANDOM_PREFIX, s.as_bytes())?;
        }
        if self.skip_verification {
            write_tlv_byte(&mut out, TAG_SKIP_VERIFICATION, 1)?;
        }
        if !self.certificate.is_empty() {
            write_tlv_bytes(&mut out, TAG_CERTIFICATE, &self.certificate)?;
        }
        if self.upstream_protocol != UpstreamProtocol::Http2 {
            write_tlv_byte(&mut out, TAG_UPSTREAM_PROTOCOL, self.upstream_protocol as u8)?;
        }
        if self.anti_dpi {
            write_tlv_byte(&mut out, TAG_ANTI_DPI, 1)?;
        }
        if !self.name.is_empty() {
            write_tlv_bytes(&mut out, TAG_NAME, self.name.as_bytes())?;
        }
        if !self.dns_upstreams.is_empty() {
            write_tlv_string_array(&mut out, TAG_DNS_UPSTREAMS, &self.dns_upstreams)?;
        }
        if !self.subscription_url.is_empty() {
            write_tlv_bytes(&mut out, TAG_SUBSCRIPTION_URL, self.subscription_url.as_bytes())?;
        }
        if !self.client_random_auth_key.is_empty() {
            let h = hex::encode(&self.client_random_auth_key);
            write_tlv_bytes(&mut out, TAG_CLIENT_RANDOM_AUTH_KEY, h.as_bytes())?;
        }
        if let Some(profile) = self.tls_profile {
            write_tlv_byte(&mut out, TAG_TLS_PROFILE, profile as u8)?;
        }

        Ok(format!("{SCHEMA}://?{}", URL_SAFE_NO_PAD.encode(&out)))
    }

    /// Emit `VERSION_2` only when required static v1 fields are omitted (`37a0f79`).
    fn lowest_version(&self) -> u8 {
        if self.hostname.is_empty()
            || self.addresses.is_empty()
            || self.username.is_empty()
            || self.password.is_empty()
        {
            VERSION_2
        } else {
            VERSION_1
        }
    }

    fn require_valid(&self) -> Result<(), TrustTunnelError> {
        if !is_valid_version(self.version) {
            return Err(TrustTunnelError::Url(format!(
                "unexpected version: {}",
                self.version
            )));
        }
        if !self.subscription_url.is_empty() {
            if !self.subscription_url.starts_with("https://") {
                return Err(TrustTunnelError::Url(
                    "subscription URL must start with https://".to_string(),
                ));
            }
        } else {
            if self.hostname.is_empty() {
                return Err(TrustTunnelError::Url("missing hostname".to_string()));
            }
            if self.username.is_empty() {
                return Err(TrustTunnelError::Url("missing username".to_string()));
            }
            if self.password.is_empty() {
                return Err(TrustTunnelError::Url("missing password".to_string()));
            }
            if self.addresses.is_empty() {
                return Err(TrustTunnelError::Url("missing addresses".to_string()));
            }
        }
        for (idx, addr) in self.addresses.iter().enumerate() {
            if !addr.is_valid() || addr.port == 0 {
                return Err(TrustTunnelError::Url(format!(
                    "address [{idx}] is invalid"
                )));
            }
        }
        Ok(())
    }
}

fn parse_tag(
    src: &[u8],
    pos: &mut usize,
    url: &mut TrustTunnelUrl,
    tag: u64,
) -> Result<(), TrustTunnelError> {
    match tag {
        TAG_VERSION => {
            let v = read_tlv_byte(src, pos, tag)?;
            if !is_valid_version(v) {
                return Err(TrustTunnelError::Url(format!("unexpected version: {v}")));
            }
            url.version = v;
        }
        TAG_HOSTNAME => url.hostname = read_tlv_string(src, pos, tag)?,
        TAG_ADDRESSES => {
            let s = read_tlv_string(src, pos, tag)?;
            let addr = Socksaddr::parse(&s);
            if !addr.is_valid() || addr.port == 0 {
                return Err(TrustTunnelError::Url(format!("invalid address: {s}")));
            }
            url.addresses.push(addr);
        }
        TAG_CUSTOM_SNI => url.custom_sni = read_tlv_string(src, pos, tag)?,
        TAG_USERNAME => url.username = read_tlv_string(src, pos, tag)?,
        TAG_PASSWORD => url.password = read_tlv_string(src, pos, tag)?,
        TAG_SKIP_VERIFICATION => url.skip_verification = read_tlv_byte(src, pos, tag)? != 0,
        TAG_CERTIFICATE => url.certificate = read_tlv_bytes(src, pos, tag)?.to_vec(),
        TAG_UPSTREAM_PROTOCOL => {
            let b = read_tlv_byte(src, pos, tag)?;
            url.upstream_protocol = UpstreamProtocol::from_u8(b)?;
        }
        TAG_ANTI_DPI => url.anti_dpi = read_tlv_byte(src, pos, tag)? != 0,
        TAG_CLIENT_RANDOM_PREFIX => {
            let s = read_tlv_string(src, pos, tag)?;
            url.client_random_prefix = ClientRandomPrefix::parse(&s)?;
        }
        TAG_NAME => url.name = read_tlv_string(src, pos, tag)?,
        TAG_DNS_UPSTREAMS => {
            let raw_arr = read_tlv_bytes(src, pos, tag)?;
            let mut apos = 0usize;
            let mut items = Vec::new();
            while apos < raw_arr.len() {
                items.push(read_tlv_string(raw_arr, &mut apos, tag)?);
            }
            url.dns_upstreams = items;
        }
        TAG_SUBSCRIPTION_URL => url.subscription_url = read_tlv_string(src, pos, tag)?,
        TAG_CLIENT_RANDOM_AUTH_KEY => {
            let s = read_tlv_string(src, pos, tag)?;
            url.client_random_auth_key = hex::decode(s).map_err(|e| {
                TrustTunnelError::Url(format!("client random auth key is not hex: {e}"))
            })?;
        }
        TAG_TLS_PROFILE => {
            let b = read_tlv_byte(src, pos, tag)?;
            url.tls_profile = Some(TlsProfile::from_u8(b)?);
        }
        _ => {
            let _ = read_tlv_bytes(src, pos, tag)?;
        }
    }
    Ok(())
}

fn read_tlv_bytes<'a>(
    src: &'a [u8],
    pos: &mut usize,
    tag: u64,
) -> Result<&'a [u8], TrustTunnelError> {
    let len_u64 = read_varint(src, pos)?;
    let rem = src.len() - *pos;
    if len_u64 > rem as u64 {
        return Err(TrustTunnelError::Url(format!(
            "invalid length of tag {tag}: {len_u64}, remaining: {rem}"
        )));
    }
    let len = len_u64 as usize;
    let slice = &src[*pos..*pos + len];
    *pos += len;
    Ok(slice)
}

fn read_tlv_byte(src: &[u8], pos: &mut usize, tag: u64) -> Result<u8, TrustTunnelError> {
    let slice = read_tlv_bytes(src, pos, tag)?;
    if slice.len() != 1 {
        if tag == TAG_VERSION {
            return Err(TrustTunnelError::Url(format!(
                "invalid version length: {}",
                slice.len()
            )));
        }
        return Err(TrustTunnelError::Url(format!(
            "invalid length of tag {tag}: {}",
            slice.len()
        )));
    }
    Ok(slice[0])
}

fn read_tlv_string(src: &[u8], pos: &mut usize, tag: u64) -> Result<String, TrustTunnelError> {
    let slice = read_tlv_bytes(src, pos, tag)?;
    String::from_utf8(slice.to_vec()).map_err(|e| TrustTunnelError::Url(e.to_string()))
}

fn varint_size_code(v: u64) -> Result<u8, TrustTunnelError> {
    if v <= MAX_VARINT_1 {
        Ok(0)
    } else if v <= MAX_VARINT_2 {
        Ok(1)
    } else if v <= MAX_VARINT_4 {
        Ok(2)
    } else if v <= MAX_VARINT_8 {
        Ok(3)
    } else {
        Err(TrustTunnelError::Url(format!("varint too large: {v}")))
    }
}

fn varint_len(v: u64) -> Result<usize, TrustTunnelError> {
    Ok(1usize << varint_size_code(v)?)
}

fn write_varint(dst: &mut Vec<u8>, v: u64) -> Result<(), TrustTunnelError> {
    let code = varint_size_code(v)?;
    let byte_len = 1usize << code;
    let encoded = v | (u64::from(code) << (byte_len * 8 - 2));
    for step in (0..byte_len).rev() {
        dst.push((encoded >> (step * 8)) as u8);
    }
    Ok(())
}

fn read_varint(src: &[u8], pos: &mut usize) -> Result<u64, TrustTunnelError> {
    if *pos >= src.len() {
        return Err(TrustTunnelError::Url("unexpected EOF".to_string()));
    }
    let first = src[*pos];
    *pos += 1;
    let byte_len = 1usize << (first >> 6);
    if *pos + (byte_len - 1) > src.len() {
        return Err(TrustTunnelError::Url("truncated varint".to_string()));
    }
    let mut val = u64::from(first & 0x3f);
    for _ in 0..(byte_len - 1) {
        val = (val << 8) | u64::from(src[*pos]);
        *pos += 1;
    }
    Ok(val)
}

fn write_tlv_byte(dst: &mut Vec<u8>, tag: u64, val: u8) -> Result<(), TrustTunnelError> {
    write_varint(dst, tag)?;
    dst.push(1);
    dst.push(val);
    Ok(())
}

fn write_tlv_bytes(dst: &mut Vec<u8>, tag: u64, val: &[u8]) -> Result<(), TrustTunnelError> {
    write_varint(dst, tag)?;
    write_varint(dst, val.len() as u64)?;
    dst.extend_from_slice(val);
    Ok(())
}

fn write_tlv_string_array(
    dst: &mut Vec<u8>,
    tag: u64,
    items: &[String],
) -> Result<(), TrustTunnelError> {
    let mut inner_len = 0usize;
    for s in items {
        inner_len += varint_len(s.len() as u64)? + s.len();
    }
    write_varint(dst, tag)?;
    write_varint(dst, inner_len as u64)?;
    for s in items {
        write_varint(dst, s.len() as u64)?;
        dst.extend_from_slice(s.as_bytes());
    }
    Ok(())
}
