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
//! SNI passthrough: peek the ClientHello and splice matching names raw.
//!
//! An empty `[[passthrough]]` table never reads the ClientHello. A miss,
//! a missing SNI, or an unreadable hello is returned to the terminating
//! path with the same bytes. A configured match never falls back to
//! termination if the upstream connect fails.

use std::collections::HashMap;
use std::io::{self, Read};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};

use crate::config::{client_net_allowed, PassthroughRoute};
use crate::limits::{BanLifecycle, RateOutcome};
use crate::proxy::upstream_pin::{
    expand_allowlist, filter_pinned_addrs_expanded, DnsCache, ExpandedPin,
};
use crate::proxy::{encode_proxy_v2, PrefixedIo, PrefixedStream};

use super::ProxyState;

/// Hard cap on bytes read while looking for a ClientHello.
pub const PASSTHROUGH_HELLO_MAX: usize = 16 * 1024;

/// Time allowed to assemble a ClientHello before the connection is closed.
pub const PASSTHROUGH_HELLO_TIMEOUT: Duration = Duration::from_secs(5);

/// What the ClientHello peek concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloKind {
    /// rustls parsed a ClientHello.
    Parsed,
    /// Bytes are not a ClientHello. Caller replays them into termination.
    Invalid,
    /// More than [`PASSTHROUGH_HELLO_MAX`] arrived before a complete hello.
    TooLarge,
    /// The peer did not finish the hello in time.
    Timeout,
    /// The peer closed before a hello.
    Eof,
}

/// Buffered ClientHello (or the bytes read before giving up).
#[derive(Debug)]
pub struct HelloPeek {
    /// Every byte taken off the socket.
    pub bytes: Vec<u8>,
    /// Lowercased SNI, when the hello parsed and carried one.
    pub sni: Option<String>,
    /// How the peek ended.
    pub kind: HelloKind,
}

/// Result of the pre-TLS decision.
pub enum PassthroughAction {
    /// Keep terminating. `prefix` is replayed before further reads.
    Continue(PrefixedIo<PrefixedStream>),
    /// The connection was spliced or rejected. The caller must return.
    Handled,
}

/// Per-name cap on spliced connections.
#[derive(Debug, Default)]
pub struct PassthroughGate {
    active: Mutex<HashMap<String, u32>>,
}

impl PassthroughGate {
    /// Empty gate.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn try_acquire(self: &Arc<Self>, sni: &str, max: u32) -> Option<PassthroughPermit> {
        let mut map = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let count = map.entry(sni.to_string()).or_insert(0);
        if *count >= max {
            return None;
        }
        *count += 1;
        Some(PassthroughPermit {
            gate: Arc::clone(self),
            sni: sni.to_string(),
        })
    }
}

struct PassthroughPermit {
    gate: Arc<PassthroughGate>,
    sni: String,
}

impl Drop for PassthroughPermit {
    fn drop(&mut self) {
        let mut map = self.gate.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = map.get_mut(&self.sni) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.sni);
            }
        }
    }
}

/// Reader that reports [`io::ErrorKind::WouldBlock`] instead of EOF.
struct BlockAtEnd<'a>(&'a [u8]);

impl Read for BlockAtEnd<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty() {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "need more tls"));
        }
        let n = self.0.len().min(buf.len());
        buf[..n].copy_from_slice(&self.0[..n]);
        self.0 = &self.0[n..];
        Ok(n)
    }
}

/// Read a ClientHello without finishing the handshake.
pub async fn peek_client_hello<S>(stream: &mut S, timeout: Duration) -> HelloPeek
where
    S: AsyncRead + Unpin,
{
    let mut acceptor = rustls::server::Acceptor::default();
    let mut bytes = Vec::new();
    let deadline = Instant::now() + timeout;
    loop {
        if Instant::now() >= deadline {
            return HelloPeek {
                bytes,
                sni: None,
                kind: HelloKind::Timeout,
            };
        }
        match acceptor.accept() {
            Ok(Some(accepted)) => {
                let sni = accepted
                    .client_hello()
                    .server_name()
                    .map(|name| name.to_ascii_lowercase());
                return HelloPeek {
                    bytes,
                    sni,
                    kind: HelloKind::Parsed,
                };
            }
            Err(_) => {
                return HelloPeek {
                    bytes,
                    sni: None,
                    kind: HelloKind::Invalid,
                };
            }
            Ok(None) => {
                let left = deadline.saturating_duration_since(Instant::now());
                let mut tmp = [0u8; 1024];
                let read = tokio::time::timeout(left, stream.read(&mut tmp)).await;
                let n = match read {
                    Err(_) => {
                        return HelloPeek {
                            bytes,
                            sni: None,
                            kind: HelloKind::Timeout,
                        };
                    }
                    Ok(Err(_)) => {
                        return HelloPeek {
                            bytes,
                            sni: None,
                            kind: HelloKind::Invalid,
                        };
                    }
                    Ok(Ok(0)) => {
                        return HelloPeek {
                            bytes,
                            sni: None,
                            kind: HelloKind::Eof,
                        };
                    }
                    Ok(Ok(n)) => n,
                };
                if bytes.len().saturating_add(n) > PASSTHROUGH_HELLO_MAX {
                    return HelloPeek {
                        bytes,
                        sni: None,
                        kind: HelloKind::TooLarge,
                    };
                }
                let fed_from = bytes.len();
                bytes.extend_from_slice(&tmp[..n]);
                let mut chunk = BlockAtEnd(&bytes[fed_from..]);
                match acceptor.read_tls(&mut chunk) {
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        return HelloPeek {
                            bytes,
                            sni: None,
                            kind: HelloKind::Invalid,
                        };
                    }
                }
            }
        }
    }
}

/// Peek only when the live table is non-empty, then splice or hand bytes back.
pub async fn maybe_passthrough(
    stream: PrefixedStream,
    client: SocketAddr,
    state: &ProxyState,
) -> PassthroughAction {
    let table = state.config.load().passthrough.clone();
    if table.is_empty() {
        return PassthroughAction::Continue(PrefixedIo::new(stream, Vec::new()));
    }
    let mut stream = stream;
    let hello = peek_client_hello(&mut stream, PASSTHROUGH_HELLO_TIMEOUT).await;
    match hello.kind {
        HelloKind::TooLarge | HelloKind::Timeout | HelloKind::Eof => {
            let reason = match hello.kind {
                HelloKind::TooLarge => "hello_too_large",
                HelloKind::Timeout => "hello_timeout",
                _ => "hello_eof",
            };
            state.audit.record_passthrough_reject(reason);
            state.audit.emit_passthrough_close(
                &client.to_string(),
                hello.sni.as_deref().unwrap_or(""),
                "",
                0,
                0,
                0,
                reason,
            );
            PassthroughAction::Handled
        }
        HelloKind::Invalid => PassthroughAction::Continue(PrefixedIo::new(stream, hello.bytes)),
        HelloKind::Parsed => {
            let Some(sni) = hello.sni.clone() else {
                return PassthroughAction::Continue(PrefixedIo::new(stream, hello.bytes));
            };
            let Some(entry) = table.iter().find(|e| e.sni == sni).cloned() else {
                return PassthroughAction::Continue(PrefixedIo::new(stream, hello.bytes));
            };
            if !admit(state, client, &entry) {
                return PassthroughAction::Handled;
            }
            let Some(_permit) = PassthroughGate::try_acquire(
                &state.passthrough_gate,
                &entry.sni,
                entry.max_connections,
            ) else {
                reject(
                    state,
                    client,
                    &entry.sni,
                    &entry.upstream,
                    "max_connections",
                );
                return PassthroughAction::Handled;
            };
            match connect_upstream(&entry, &state.dns_cache).await {
                Ok(upstream) => {
                    splice(stream, upstream, client, &entry, &hello.bytes, state).await;
                    PassthroughAction::Handled
                }
                Err(reason) => {
                    reject(state, client, &entry.sni, &entry.upstream, reason);
                    PassthroughAction::Handled
                }
            }
        }
    }
}

fn admit(state: &ProxyState, client: SocketAddr, entry: &PassthroughRoute) -> bool {
    let cfg = state.config.load();
    let rate = state.limiter.check_rate(client.ip(), &cfg.limits);
    if let Some(life) = &rate.lifecycle {
        match life {
            BanLifecycle::Applied {
                duration_secs,
                strikes,
            } => {
                state
                    .audit
                    .emit_ip_ban(&client.to_string(), None, *duration_secs, *strikes);
            }
            BanLifecycle::Extended {
                duration_secs,
                previous_remaining_secs,
            } => {
                state.audit.emit_ip_ban_extend(
                    &client.to_string(),
                    None,
                    *duration_secs,
                    *previous_remaining_secs,
                );
            }
            BanLifecycle::Expired => {
                state.audit.emit_ip_unban(&client.to_string(), None);
            }
        }
    }
    if rate.outcome != RateOutcome::Allow {
        let reason = if rate.outcome == RateOutcome::Banned {
            "ip_banned"
        } else {
            "rate_limit"
        };
        reject(state, client, &entry.sni, &entry.upstream, reason);
        return false;
    }
    if !client_net_allowed(client.ip(), &entry.client_allowlist, &entry.client_denylist) {
        reject(state, client, &entry.sni, &entry.upstream, "client_net");
        return false;
    }
    if entry.rate_limit_per_ip > 0 {
        let burst = cfg.limits.rate_limit_burst.max(1);
        let key = format!("passthrough\0{}", entry.sni);
        if state
            .limiter
            .check_route_rate(client.ip(), &key, entry.rate_limit_per_ip, burst)
            != RateOutcome::Allow
        {
            reject(state, client, &entry.sni, &entry.upstream, "rate_limit");
            return false;
        }
    }
    true
}

fn reject(state: &ProxyState, client: SocketAddr, sni: &str, upstream: &str, reason: &str) {
    state.audit.record_passthrough_reject(reason);
    state
        .audit
        .emit_passthrough_close(&client.to_string(), sni, upstream, 0, 0, 0, reason);
    debug!(%client, sni, reason, "passthrough rejected");
}

async fn connect_upstream(
    entry: &PassthroughRoute,
    cache: &DnsCache,
) -> Result<TcpStream, &'static str> {
    let Some((host, port)) = split_host_port(&entry.upstream) else {
        return Err("upstream_connect");
    };
    let addrs = cache
        .resolve_host_addrs(&host, port, Duration::from_secs(60))
        .await
        .map_err(|_| "upstream_connect")?;
    let allowed = if entry.upstream_allowlist.is_empty() {
        addrs
            .into_iter()
            .filter(|addr| addr.ip().is_loopback())
            .collect::<Vec<_>>()
    } else {
        let pin = expand_allowlist(&entry.upstream_allowlist, cache, Duration::from_secs(60)).await;
        if matches!(pin, ExpandedPin::Unrestricted) {
            Vec::new()
        } else {
            filter_pinned_addrs_expanded(&addrs, &pin)
        }
    };
    if allowed.is_empty() {
        return Err("upstream_pin");
    }
    let timeout = Duration::from_secs(entry.connect_timeout_secs.max(1));
    let mut last = "upstream_connect";
    for addr in allowed.into_iter().take(3) {
        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => {
                warn!(%addr, %error, "passthrough upstream connect failed");
                last = "upstream_connect";
            }
            Err(_) => last = "upstream_connect",
        }
    }
    Err(last)
}

fn split_host_port(raw: &str) -> Option<(String, u16)> {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return Some((host.to_string(), port.parse().ok()?));
    }
    let (host, port) = raw.rsplit_once(':')?;
    Some((host.to_string(), port.parse().ok()?))
}

async fn splice(
    mut client: PrefixedStream,
    mut upstream: TcpStream,
    peer: SocketAddr,
    entry: &PassthroughRoute,
    hello: &[u8],
    state: &ProxyState,
) {
    let started = Instant::now();
    state.audit.record_passthrough_open();
    state
        .audit
        .emit_passthrough_open(&peer.to_string(), &entry.sni, &entry.upstream);
    let mut bytes_in = 0u64;
    let mut bytes_out = 0u64;
    let reason = if entry.proxy_protocol_outbound == "v2" {
        let local = upstream
            .local_addr()
            .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 0)));
        let header = encode_proxy_v2(peer, local);
        match upstream.write_all(&header).await {
            Ok(()) => "ok",
            Err(error) => {
                debug!(%error, "passthrough PROXY v2 write failed");
                "io"
            }
        }
    } else {
        "ok"
    };
    let reason = if reason == "ok" {
        match upstream.write_all(hello).await {
            Ok(()) => {
                bytes_in += hello.len() as u64;
                copy_both(
                    &mut client,
                    &mut upstream,
                    &mut bytes_in,
                    &mut bytes_out,
                    Duration::from_secs(entry.idle_timeout_secs.max(1)),
                    Duration::from_secs(entry.max_duration_secs.max(1)),
                )
                .await
            }
            Err(error) => {
                debug!(%error, "passthrough hello write failed");
                "io"
            }
        }
    } else {
        reason
    };
    let _ = client.shutdown().await;
    let _ = upstream.shutdown().await;
    state.audit.record_passthrough_bytes(bytes_in, bytes_out);
    state.audit.emit_passthrough_close(
        &peer.to_string(),
        &entry.sni,
        &entry.upstream,
        bytes_in,
        bytes_out,
        started.elapsed().as_millis() as u64,
        reason,
    );
}

async fn copy_both<C, U>(
    client: &mut C,
    upstream: &mut U,
    bytes_in: &mut u64,
    bytes_out: &mut u64,
    idle: Duration,
    max_duration: Duration,
) -> &'static str
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let end = Instant::now() + max_duration;
    let mut cbuf = [0u8; 8192];
    let mut ubuf = [0u8; 8192];
    loop {
        if Instant::now() >= end {
            return "duration";
        }
        let idle_left = idle;
        let total_left = end.saturating_duration_since(Instant::now());
        let slice = idle_left.min(total_left);
        tokio::select! {
            _ = tokio::time::sleep(slice) => {
                if Instant::now() >= end {
                    return "duration";
                }
                return "idle";
            }
            read = client.read(&mut cbuf) => {
                match read {
                    Ok(0) => return "client_eof",
                    Ok(n) => {
                        if write_all_timeout(upstream, &cbuf[..n], slice).await.is_err() {
                            return "io";
                        }
                        *bytes_in += n as u64;
                    }
                    Err(_) => return "io",
                }
            }
            read = upstream.read(&mut ubuf) => {
                match read {
                    Ok(0) => return "upstream_eof",
                    Ok(n) => {
                        if write_all_timeout(client, &ubuf[..n], slice).await.is_err() {
                            return "io";
                        }
                        *bytes_out += n as u64;
                    }
                    Err(_) => return "io",
                }
            }
        }
    }
}

async fn write_all_timeout<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut buf: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    while !buf.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "write idle"));
        }
        let n = tokio::time::timeout(left, writer.write(buf))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write idle"))??;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "passthrough write stalled",
            ));
        }
        buf = &buf[n..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn slow_hello_times_out() {
        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::spawn(async move {
            let _ = client.write_all(&[0x16]).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        let peek = peek_client_hello(&mut server, Duration::from_millis(80)).await;
        assert_eq!(peek.kind, HelloKind::Timeout);
    }

    #[tokio::test]
    async fn oversized_hello_stops() {
        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut rec = vec![0x16, 0x03, 0x01, 0x40, 0x00];
            rec.extend(std::iter::repeat(0u8).take(16 * 1024));
            let _ = client.write_all(&rec).await;
        });
        let peek = peek_client_hello(&mut server, Duration::from_secs(2)).await;
        assert_eq!(peek.kind, HelloKind::TooLarge);
        assert!(peek.bytes.len() <= PASSTHROUGH_HELLO_MAX);
    }
}
