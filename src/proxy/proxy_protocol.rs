// Copyright 2026 Wolfgang Preier
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! PROXY protocol v1/v2 encoders (outbound) and inbound trust/parse (allowlist).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::config::ip_in_allowlist;

/// PROXY v2 signature.
pub const PROXY_V2_SIG: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

/// Maximum PROXY v2 payload length (addresses + TLVs) accepted before rejecting.
const MAX_PROXY_V2_PAYLOAD: usize = 4096;

/// Whether an inbound PROXY frame from `peer` may be trusted.
///
/// Default policy: inbound PROXY is off; when enabled, peer must match allowlist CIDRs.
#[must_use]
pub fn inbound_proxy_trusted(peer: IpAddr, enabled: bool, allowlist: &[String]) -> bool {
    if !enabled {
        return false;
    }
    ip_in_allowlist(peer, allowlist)
}

/// Outbound PROXY version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyVersion {
    /// Disabled.
    Off,
    /// Human-readable v1.
    V1,
    /// Binary v2.
    V2,
}

impl ProxyVersion {
    /// Parse config string.
    pub fn parse(s: &str) -> Self {
        match s {
            "v1" => Self::V1,
            "v2" => Self::V2,
            _ => Self::Off,
        }
    }
}

/// Encode PROXY v1 header line (including trailing CRLF).
pub fn encode_proxy_v1(client: SocketAddr, server: SocketAddr) -> Vec<u8> {
    match (client.ip(), server.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => format!(
            "PROXY TCP4 {} {} {} {}\r\n",
            client.ip(),
            server.ip(),
            client.port(),
            server.port()
        )
        .into_bytes(),
        (IpAddr::V6(_), IpAddr::V6(_)) => format!(
            "PROXY TCP6 {} {} {} {}\r\n",
            client.ip(),
            server.ip(),
            client.port(),
            server.port()
        )
        .into_bytes(),
        _ => b"PROXY UNKNOWN\r\n".to_vec(),
    }
}

/// Encode PROXY protocol v2 binary header (LOCAL/PROXY command for stream).
pub fn encode_proxy_v2(client: SocketAddr, server: SocketAddr) -> Vec<u8> {
    // Signature
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(PROXY_V2_SIG);
    // ver_cmd: version=2, command=PROXY (0x1)
    buf.push(0x21);
    match (client.ip(), server.ip()) {
        (IpAddr::V4(c), IpAddr::V4(s)) => {
            // family=AF_INET (0x1), protocol=STREAM (0x1) => 0x11
            buf.push(0x11);
            buf.extend_from_slice(&12u16.to_be_bytes()); // addr length
            buf.extend_from_slice(&c.octets());
            buf.extend_from_slice(&s.octets());
            buf.extend_from_slice(&client.port().to_be_bytes());
            buf.extend_from_slice(&server.port().to_be_bytes());
        }
        (IpAddr::V6(c), IpAddr::V6(s)) => {
            buf.push(0x21); // AF_INET6 | STREAM
            buf.extend_from_slice(&36u16.to_be_bytes());
            buf.extend_from_slice(&c.octets());
            buf.extend_from_slice(&s.octets());
            buf.extend_from_slice(&client.port().to_be_bytes());
            buf.extend_from_slice(&server.port().to_be_bytes());
        }
        _ => {
            // Mixed families: emit LOCAL (no addr)
            buf.clear();
            buf.extend_from_slice(PROXY_V2_SIG);
            buf.push(0x20); // ver 2, LOCAL
            buf.push(0x00);
            buf.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    buf
}

/// Why an inbound PROXY frame was rejected (pre-HTTP; for JSONL audit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyRejectReason {
    /// Framing seen but inbound disabled and/or TCP peer not on allowlist.
    UntrustedOrDisabled,
    /// Plaintext PROXY while `inbound_placement = "after_tls"`.
    PlaintextWhenAfterTls,
    /// Framing present but truncated or unparsable.
    Malformed,
}

impl ProxyRejectReason {
    /// Stable audit / metrics reason string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UntrustedOrDisabled => "untrusted_or_disabled",
            Self::PlaintextWhenAfterTls => "plaintext_when_after_tls",
            Self::Malformed => "malformed",
        }
    }
}

/// Result of probing the start of a TCP stream for an inbound PROXY header.
#[derive(Debug)]
pub enum InboundProbe {
    /// No PROXY framing; `leftover` must be replayed to the HTTP/TLS stack.
    Absent {
        /// Bytes already read that are not a PROXY header.
        leftover: Vec<u8>,
    },
    /// Trusted peer sent a valid PROXY header; use `client` for rate-limit / logging.
    Accepted {
        /// Address claimed by the PROXY header.
        client: SocketAddr,
        /// Bytes after the PROXY header (start of HTTP/TLS).
        leftover: Vec<u8>,
    },
    /// PROXY framing from an untrusted peer (injection) or malformed header.
    Rejected(ProxyRejectReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProxyV1Parsed {
    Client(SocketAddr, usize),
    Unknown(usize),
}

fn looks_like_proxy_v1(buf: &[u8]) -> bool {
    buf.starts_with(b"PROXY ")
}

fn looks_like_proxy_v2(buf: &[u8]) -> bool {
    buf.len() >= 12 && &buf[..12] == PROXY_V2_SIG.as_slice()
}

fn is_prefix_of_v1_or_v2(buf: &[u8]) -> bool {
    let v1_prefix = buf.len() < 6 && b"PROXY ".starts_with(buf);
    let v2_prefix = buf.len() < 12 && PROXY_V2_SIG.starts_with(buf);
    v1_prefix || v2_prefix
}

/// Parse PROXY v1 from a buffer that starts with `PROXY `; returns client or UNKNOWN and bytes consumed.
fn parse_proxy_v1_detail(buf: &[u8]) -> Option<ProxyV1Parsed> {
    let end = buf.windows(2).position(|w| w == b"\r\n")?;
    let line = std::str::from_utf8(&buf[..end]).ok()?;
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() < 2 || parts[0] != "PROXY" {
        return None;
    }
    if parts[1] == "UNKNOWN" {
        return Some(ProxyV1Parsed::Unknown(end + 2));
    }
    // PROXY TCP4|TCP6 cIP sIP cPort sPort
    if parts.len() != 6 {
        return None;
    }
    let cip: IpAddr = parts[2].parse().ok()?;
    let sip: IpAddr = parts[3].parse().ok()?;
    let family_ok = matches!(
        (parts[1], cip, sip),
        ("TCP4", IpAddr::V4(_), IpAddr::V4(_)) | ("TCP6", IpAddr::V6(_), IpAddr::V6(_))
    );
    if !family_ok {
        return None;
    }
    let cport: u16 = parts[4].parse().ok()?;
    let _sport: u16 = parts[5].parse().ok()?;
    Some(ProxyV1Parsed::Client(SocketAddr::new(cip, cport), end + 2))
}

#[cfg(test)]
fn parse_proxy_v1(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    match parse_proxy_v1_detail(buf) {
        Some(ProxyV1Parsed::Client(addr, n)) => Some((addr, n)),
        _ => None,
    }
}

/// Parse PROXY v2 from a buffer that starts with the v2 signature.
fn parse_proxy_v2(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    if buf.len() < 16 {
        return None;
    }
    let ver_cmd = buf[12];
    if (ver_cmd >> 4) != 2 {
        return None;
    }
    let fam = buf[13];
    let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    if len > MAX_PROXY_V2_PAYLOAD || buf.len() < 16 + len {
        return None;
    }
    let cmd = ver_cmd & 0x0f;
    if cmd != 1 {
        // 0 = LOCAL handled by caller; >1 is invalid per spec.
        return None;
    }
    let addr = &buf[16..16 + len];
    let client = match fam {
        0x11 if len >= 12 => {
            let ip = Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]);
            let port = u16::from_be_bytes([addr[8], addr[9]]);
            SocketAddr::new(IpAddr::V4(ip), port)
        }
        0x21 if len >= 36 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&addr[0..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([addr[32], addr[33]]);
            SocketAddr::new(IpAddr::V6(ip), port)
        }
        _ => return None,
    };
    Some((client, 16 + len))
}

/// Whether inbound PROXY should be parsed on the plaintext TCP byte stream (before TLS).
#[must_use]
pub fn inbound_on_plaintext(enabled: bool, placement: &str) -> bool {
    enabled && placement != "after_tls"
}

/// Whether inbound PROXY should be parsed on the decrypted TLS byte stream (after handshake).
#[must_use]
pub fn inbound_on_tls(enabled: bool, placement: &str) -> bool {
    enabled && placement == "after_tls"
}

/// Probe any async reader for an inbound PROXY header under the allowlist policy.
///
/// Fail-closed: any PROXY framing is rejected unless `enabled` and the TCP peer
/// is in `allowlist`. When inbound is disabled (default), PROXY injection attempts are dropped.
pub async fn probe_inbound_proxy_reader<R: AsyncRead + Unpin>(
    stream: &mut R,
    peer: SocketAddr,
    enabled: bool,
    allowlist: &[String],
) -> io::Result<InboundProbe> {
    let mut buf = Vec::with_capacity(64);
    let mut tmp = [0u8; 16];
    loop {
        let want = if buf.is_empty() {
            16
        } else {
            (12usize.saturating_sub(buf.len())).max(1)
        };
        let n = stream.read(&mut tmp[..want]).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(InboundProbe::Absent {
                    leftover: Vec::new(),
                });
            }
            if buf.len() >= 4 && PROXY_V2_SIG.starts_with(&buf) {
                if !inbound_proxy_trusted(peer.ip(), enabled, allowlist) {
                    return Ok(InboundProbe::Rejected(
                        ProxyRejectReason::UntrustedOrDisabled,
                    ));
                }
                return Ok(InboundProbe::Rejected(ProxyRejectReason::Malformed));
            }
            return Ok(InboundProbe::Absent { leftover: buf });
        }
        buf.extend_from_slice(&tmp[..n]);
        if looks_like_proxy_v1(&buf) || looks_like_proxy_v2(&buf) || !is_prefix_of_v1_or_v2(&buf) {
            break;
        }
    }

    if looks_like_proxy_v1(&buf) {
        if !inbound_proxy_trusted(peer.ip(), enabled, allowlist) {
            return Ok(InboundProbe::Rejected(
                ProxyRejectReason::UntrustedOrDisabled,
            ));
        }
        while !buf.windows(2).any(|w| w == b"\r\n") {
            let mut b = [0u8; 1];
            let k = stream.read(&mut b).await?;
            if k == 0 {
                return Ok(InboundProbe::Rejected(ProxyRejectReason::Malformed));
            }
            buf.push(b[0]);
            if buf.len() > 108 {
                return Ok(InboundProbe::Rejected(ProxyRejectReason::Malformed));
            }
        }
        return match parse_proxy_v1_detail(&buf) {
            Some(ProxyV1Parsed::Client(client, consumed)) => Ok(InboundProbe::Accepted {
                client,
                leftover: buf[consumed..].to_vec(),
            }),
            Some(ProxyV1Parsed::Unknown(consumed)) => Ok(InboundProbe::Absent {
                leftover: buf[consumed..].to_vec(),
            }),
            None => Ok(InboundProbe::Rejected(ProxyRejectReason::Malformed)),
        };
    }

    if looks_like_proxy_v2(&buf) {
        while buf.len() < 16 {
            let mut b = [0u8; 1];
            let k = stream.read(&mut b).await?;
            if k == 0 {
                if !inbound_proxy_trusted(peer.ip(), enabled, allowlist) {
                    return Ok(InboundProbe::Rejected(
                        ProxyRejectReason::UntrustedOrDisabled,
                    ));
                }
                return Ok(InboundProbe::Rejected(ProxyRejectReason::Malformed));
            }
            buf.push(b[0]);
        }
        if !inbound_proxy_trusted(peer.ip(), enabled, allowlist) {
            return Ok(InboundProbe::Rejected(
                ProxyRejectReason::UntrustedOrDisabled,
            ));
        }
        let ver_cmd = buf[12];
        if (ver_cmd >> 4) != 2 {
            return Ok(InboundProbe::Rejected(ProxyRejectReason::Malformed));
        }
        let cmd = ver_cmd & 0x0f;
        if cmd > 1 {
            return Ok(InboundProbe::Rejected(ProxyRejectReason::Malformed));
        }
        let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
        if len > MAX_PROXY_V2_PAYLOAD {
            return Ok(InboundProbe::Rejected(ProxyRejectReason::Malformed));
        }
        while buf.len() < 16 + len {
            let mut b = [0u8; 1];
            let k = stream.read(&mut b).await?;
            if k == 0 {
                return Ok(InboundProbe::Rejected(ProxyRejectReason::Malformed));
            }
            buf.push(b[0]);
        }
        if cmd == 0 {
            return Ok(InboundProbe::Absent {
                leftover: buf[16 + len..].to_vec(),
            });
        }
        return match parse_proxy_v2(&buf) {
            Some((client, consumed)) => Ok(InboundProbe::Accepted {
                client,
                leftover: buf[consumed..].to_vec(),
            }),
            None => Ok(InboundProbe::Rejected(ProxyRejectReason::Malformed)),
        };
    }

    Ok(InboundProbe::Absent { leftover: buf })
}

/// Probe `stream` for an inbound PROXY header under the allowlist policy.
pub async fn probe_inbound_proxy(
    stream: &mut TcpStream,
    peer: SocketAddr,
    enabled: bool,
    allowlist: &[String],
) -> io::Result<InboundProbe> {
    probe_inbound_proxy_reader(stream, peer, enabled, allowlist).await
}

/// Stream with a byte prefix replayed before the underlying I/O.
pub struct PrefixedIo<S> {
    prefix: std::io::Cursor<Vec<u8>>,
    inner: S,
}

impl<S> PrefixedIo<S> {
    /// Wrap `inner`, replaying `prefix` first (may be empty).
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            prefix: std::io::Cursor::new(prefix),
            inner,
        }
    }

    /// Consume this wrapper, returning the inner stream and any unread prefix bytes.
    pub fn into_parts(self) -> (S, Vec<u8>) {
        let pos = self.prefix.position() as usize;
        let rest = self.prefix.into_inner()[pos..].to_vec();
        (self.inner, rest)
    }

    /// Access inner stream.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Mutable access to inner stream.
    pub fn inner_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

/// TCP stream with optional replay prefix (alias used on plaintext accept path).
pub type PrefixedStream = PrefixedIo<TcpStream>;

impl PrefixedIo<TcpStream> {
    /// Underlying peer address.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.inner.peer_addr()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let pos = self.prefix.position() as usize;
        let prefix_len = self.prefix.get_ref().len();
        if pos < prefix_len {
            let rest = &self.prefix.get_ref()[pos..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            self.prefix.set_position((pos + n) as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Accept a connection, apply inbound PROXY policy, return stream + effective client address.
///
/// `Ok(Err(reason))` means PROXY framing was rejected (connection should be dropped).
pub async fn accept_with_inbound_proxy(
    mut stream: TcpStream,
    peer: SocketAddr,
    enabled: bool,
    allowlist: &[String],
) -> io::Result<Result<(PrefixedStream, SocketAddr), ProxyRejectReason>> {
    match probe_inbound_proxy(&mut stream, peer, enabled, allowlist).await? {
        InboundProbe::Absent { leftover } => Ok(Ok((PrefixedStream::new(stream, leftover), peer))),
        InboundProbe::Accepted { client, leftover } => {
            Ok(Ok((PrefixedStream::new(stream, leftover), client)))
        }
        InboundProbe::Rejected(reason) => Ok(Err(reason)),
    }
}

/// Like [`accept_with_inbound_proxy`], but respects `inbound_placement`.
///
/// When `placement == "after_tls"`, plaintext PROXY is **not** trusted: framing is rejected
/// (fail-closed) so PP2-over-TLS is the only accepted inbound PROXY path.
pub async fn accept_with_inbound_proxy_placement(
    stream: TcpStream,
    peer: SocketAddr,
    enabled: bool,
    allowlist: &[String],
    placement: &str,
) -> io::Result<Result<(PrefixedStream, SocketAddr), ProxyRejectReason>> {
    if inbound_on_plaintext(enabled, placement) {
        return accept_with_inbound_proxy(stream, peer, enabled, allowlist).await;
    }
    // after_tls or inbound disabled: still reject plaintext PROXY injection attempts.
    // When disabled, probe with enabled=false → Rejected on PROXY framing.
    // When after_tls, probe with enabled=false so plaintext PROXY cannot spoof.
    match accept_with_inbound_proxy(stream, peer, false, allowlist).await? {
        Ok(v) => Ok(Ok(v)),
        Err(reason) => {
            let reason = if enabled && placement == "after_tls" {
                ProxyRejectReason::PlaintextWhenAfterTls
            } else {
                reason
            };
            Ok(Err(reason))
        }
    }
}

/// Apply inbound PROXY probe to an already-decrypted stream (PP2 over TLS).
///
/// `Ok(Err(reason))` means post-TLS PROXY framing was rejected.
pub async fn apply_inbound_after_tls<R: AsyncRead + Unpin>(
    stream: &mut R,
    peer: SocketAddr,
    enabled: bool,
    allowlist: &[String],
    placement: &str,
) -> io::Result<Result<(SocketAddr, Vec<u8>), ProxyRejectReason>> {
    if !inbound_on_tls(enabled, placement) {
        return Ok(Ok((peer, Vec::new())));
    }
    match probe_inbound_proxy_reader(stream, peer, enabled, allowlist).await? {
        InboundProbe::Absent { leftover } => Ok(Ok((peer, leftover))),
        InboundProbe::Accepted { client, leftover } => Ok(Ok((client, leftover))),
        InboundProbe::Rejected(reason) => Ok(Err(reason)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_roundtrip_shape() {
        let c: SocketAddr = "1.2.3.4:12345".parse().unwrap();
        let s: SocketAddr = "5.6.7.8:443".parse().unwrap();
        let b = encode_proxy_v1(c, s);
        let s = String::from_utf8(b).unwrap();
        assert!(s.starts_with("PROXY TCP4 1.2.3.4 5.6.7.8 12345 443\r\n"));
    }

    #[test]
    fn v1_mixed_family_emits_unknown() {
        let c: SocketAddr = "1.2.3.4:12345".parse().unwrap();
        let s: SocketAddr = "[::1]:443".parse().unwrap();
        assert_eq!(encode_proxy_v1(c, s), b"PROXY UNKNOWN\r\n");
    }

    #[test]
    fn inbound_trust_default_deny() {
        let ip: IpAddr = "10.0.0.1".parse().unwrap();
        assert!(!inbound_proxy_trusted(ip, false, &["10.0.0.0/8".into()]));
        assert!(inbound_proxy_trusted(ip, true, &["10.0.0.0/8".into()]));
        assert!(!inbound_proxy_trusted(ip, true, &["192.168.0.0/16".into()]));
    }

    #[test]
    fn placement_helpers() {
        assert!(inbound_on_plaintext(true, "before_tls"));
        assert!(!inbound_on_plaintext(true, "after_tls"));
        assert!(!inbound_on_plaintext(false, "before_tls"));
        assert!(inbound_on_tls(true, "after_tls"));
        assert!(!inbound_on_tls(true, "before_tls"));
        assert!(!inbound_on_tls(false, "after_tls"));
    }

    #[test]
    fn v2_signature_and_ports() {
        let c: SocketAddr = "10.0.0.1:40000".parse().unwrap();
        let s: SocketAddr = "10.0.0.2:9080".parse().unwrap();
        let b = encode_proxy_v2(c, s);
        assert_eq!(&b[..12], PROXY_V2_SIG.as_slice());
        assert_eq!(b[12], 0x21);
        assert_eq!(b[13], 0x11);
        assert_eq!(u16::from_be_bytes([b[14], b[15]]), 12);
        assert_eq!(&b[16..20], &[10, 0, 0, 1]);
        assert_eq!(&b[20..24], &[10, 0, 0, 2]);
        assert_eq!(u16::from_be_bytes([b[24], b[25]]), 40000);
        assert_eq!(u16::from_be_bytes([b[26], b[27]]), 9080);
    }

    #[test]
    fn parse_v1_client() {
        let raw = b"PROXY TCP4 203.0.113.9 10.0.0.1 4444 443\r\nGET / HTTP/1.1\r\n";
        let (client, n) = parse_proxy_v1(raw).unwrap();
        assert_eq!(client, "203.0.113.9:4444".parse().unwrap());
        assert!(raw[n..].starts_with(b"GET /"));
    }

    #[test]
    fn parse_v1_unknown_consumes_header() {
        let raw = b"PROXY UNKNOWN\r\nGET / HTTP/1.1\r\n";
        match parse_proxy_v1_detail(raw) {
            Some(ProxyV1Parsed::Unknown(n)) => assert!(raw[n..].starts_with(b"GET /")),
            other => panic!("expected Unknown, got {other:?}"),
        }
    }

    #[test]
    fn parse_v2_client() {
        let c: SocketAddr = "203.0.113.9:4444".parse().unwrap();
        let s: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let mut raw = encode_proxy_v2(c, s);
        raw.extend_from_slice(b"GET / HTTP/1.1\r\n");
        let (client, n) = parse_proxy_v2(&raw).unwrap();
        assert_eq!(client, c);
        assert!(raw[n..].starts_with(b"GET /"));
    }

    #[test]
    fn parse_v2_rejects_bad_version_nibble() {
        let c: SocketAddr = "203.0.113.9:4444".parse().unwrap();
        let s: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let mut raw = encode_proxy_v2(c, s);
        raw[12] = 0x31;
        assert!(parse_proxy_v2(&raw).is_none());
    }

    #[tokio::test]
    async fn fragmented_v1_from_untrusted_peer_is_rejected() {
        use tokio::io::AsyncWriteExt;
        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::spawn(async move {
            for &b in b"PROXY TCP4 203.0.113.9 10.0.0.1 4444 443\r\n" {
                client.write_all(&[b]).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let peer: SocketAddr = "198.51.100.5:5555".parse().unwrap();
        let res = probe_inbound_proxy_reader(&mut server, peer, false, &[])
            .await
            .unwrap();
        assert!(matches!(
            res,
            InboundProbe::Rejected(ProxyRejectReason::UntrustedOrDisabled)
        ));
    }
}
