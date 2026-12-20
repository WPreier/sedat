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
//! Upstream forwarding with optional PROXY header, IP pin, and HTTPS/mTLS.
//!
//! Request bodies are streamed with HTTP/1.1 chunked transfer (or omitted for
//! bodyless safe methods). Response bodies are streamed via a channel under
//! `max_body_bytes` (fail-closed), including decoded upstream
//! `Transfer-Encoding: chunked` payloads.

use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame};
use hyper::{Method, Request, Response, Uri};
use rustls::pki_types::ServerName;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::ProxyProtocolConfig;

use super::pool::{max_attempts, method_retryable, ordered_attempts, UpstreamHealth};
use super::proxy_protocol::{encode_proxy_v1, encode_proxy_v2, ProxyVersion};
use super::router::RouteMatch;
use super::upstream_mtls::{build_upstream_client_config, UpstreamTlsPaths};
use super::upstream_pin::{
    expand_allowlist, filter_pinned_addrs_expanded, ip_allowed_by_pin, DnsCache, ExpandedPin,
};

/// Maximum length of a single chunk-size or trailer line from an upstream.
const MAX_CHUNK_LINE_BYTES: usize = 8 * 1024;
/// Maximum number of interim 1xx responses skipped before a final response.
const MAX_INTERIM_RESPONSES: usize = 8;

/// Boxed body error used across proxy responses.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
/// Streaming / full response body type.
pub type ForwardBody = http_body_util::combinators::BoxBody<Bytes, BoxError>;

/// Proxy forwarding error.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// Bad upstream URL.
    #[error("invalid upstream URL: {0}")]
    BadUpstream(String),
    /// Connect/IO failure.
    #[error("upstream I/O: {0}")]
    Io(#[from] std::io::Error),
    /// Hyper client error.
    #[error("hyper: {0}")]
    Hyper(String),
    /// Body too large.
    #[error("request body exceeds limit")]
    BodyTooLarge,
    /// Resolved / connected upstream IP not in route allowlist (fail-closed).
    #[error("upstream IP not allowed by pin: {0}")]
    UpstreamNotAllowed(String),
    /// Upstream TLS / mTLS setup or handshake failed.
    #[error("upstream TLS: {0}")]
    Tls(String),
    /// Overall or response-phase timeout exceeded.
    #[error("upstream timeout")]
    Timeout,
    /// All pool members unhealthy (health probing enabled).
    #[error("all upstreams down")]
    AllUpstreamsDown,
    /// Upstream returned 502/503/504 before body was forwarded (retryable).
    #[error("upstream gateway status {0}")]
    UpstreamGateway(u16),
}

/// Optional request-id injection: `(header_name, value)` set on the upstream
/// HTTP request **after** any PROXY framing.
pub type RequestIdFwd<'a> = Option<(&'a str, &'a str)>;

/// Hyper body fed by upstream response DATA chunks.
struct UpstreamChanBody {
    rx: tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>,
}

impl Body for UpstreamChanBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(buf))) => Poll::Ready(Some(Ok(Frame::data(buf)))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn box_upstream_body(body: UpstreamChanBody) -> ForwardBody {
    body.map_err(|e| -> BoxError { Box::new(e) }).boxed()
}

fn is_standard_hop_by_hop(name: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("proxy-authenticate")
        || name.eq_ignore_ascii_case("proxy-authorization")
        || name.eq_ignore_ascii_case("proxy-connection")
        || name.eq_ignore_ascii_case("te")
        || name.eq_ignore_ascii_case("trailer")
        || name.eq_ignore_ascii_case("transfer-encoding")
        || name.eq_ignore_ascii_case("upgrade")
}

fn connection_nominated_headers(headers: &http::HeaderMap) -> Vec<String> {
    let mut nominated = Vec::new();
    for val in headers.get_all(http::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let t = token.trim();
                if !t.is_empty() {
                    nominated.push(t.to_ascii_lowercase());
                }
            }
        }
    }
    nominated
}

fn is_bodyless_request<B: Body>(parts: &http::request::Parts, body: &B) -> bool {
    let method_bodyless = matches!(
        parts.method,
        Method::GET | Method::HEAD | Method::DELETE | Method::OPTIONS | Method::TRACE
    );
    if !method_bodyless {
        return false;
    }
    let has_framing = parts.headers.contains_key(http::header::CONTENT_LENGTH)
        || parts.headers.contains_key(http::header::TRANSFER_ENCODING);
    !has_framing && (body.is_end_stream() || body.size_hint().exact() == Some(0))
}

/// Forward `req` to the matched upstream (pool + optional idempotent retry).
///
/// `response_timeout` caps waiting for upstream response headers and the body
/// pump; use a larger value than the outer request timeout for slow downloads.
#[allow(clippy::too_many_arguments)]
pub async fn proxy_request<B>(
    req: Request<B>,
    client_addr: SocketAddr,
    route: &RouteMatch,
    pp: &ProxyProtocolConfig,
    max_body: usize,
    max_response_body: usize,
    response_timeout: Duration,
    response_idle: Duration,
    request_id: RequestIdFwd<'_>,
    dns_cache: &DnsCache,
    health: &UpstreamHealth,
) -> Result<Response<ForwardBody>, ProxyError>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let ordered = ordered_attempts(route, health).map_err(|_| ProxyError::AllUpstreamsDown)?;
    let can_retry = method_retryable(req.method(), &route.retry_methods);
    // Total connect/forward attempts; with a pool, each retry prefers the next member.
    let tries = if can_retry {
        max_attempts(route.retry_max)
    } else {
        1
    };
    let retry_gateway = can_retry && tries > 1;

    let (parts, body) = req.into_parts();

    // Rebuild path: strip matched prefix unless prefix is `/` or the route
    // asks to keep it (`strip_prefix = false`).
    let orig_path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let forward_path = if !route.strip_prefix || route.prefix == "/" {
        orig_path.to_string()
    } else {
        let stripped = orig_path.strip_prefix(&route.prefix).unwrap_or(orig_path);
        if stripped.is_empty() {
            "/".into()
        } else if stripped.starts_with('/') {
            stripped.to_string()
        } else {
            format!("/{stripped}")
        }
    };

    let outbound = if route.proxy_protocol_outbound.is_empty() {
        pp.outbound.as_str()
    } else {
        route.proxy_protocol_outbound.as_str()
    };
    let version = ProxyVersion::parse(outbound);
    let refresh = Duration::from_secs(route.upstream_dns_refresh_secs);

    // Buffer request body when more than one attempt is possible (body is one-shot).
    if tries > 1 {
        let buffered = collect_limited_body(body, max_body).await?;
        let mut last_err = ProxyError::AllUpstreamsDown;
        for attempt in 0..tries {
            if attempt > 0 && route.retry_backoff_ms > 0 {
                tokio::time::sleep(Duration::from_millis(route.retry_backoff_ms)).await;
            }
            let upstream_url = &ordered[attempt % ordered.len()];
            match forward_once(
                &parts,
                Full::new(buffered.clone()),
                &forward_path,
                upstream_url,
                client_addr,
                route,
                pp,
                version,
                max_body,
                max_response_body,
                response_timeout,
                response_idle,
                request_id,
                dns_cache,
                refresh,
                retry_gateway && attempt + 1 < tries,
            )
            .await
            {
                Ok(resp) => {
                    note_passive_success(route, health, upstream_url);
                    return Ok(resp);
                }
                Err(e) => {
                    note_passive_error(route, health, upstream_url, &e);
                    last_err = e;
                    if attempt + 1 >= tries || !is_retryable_proxy_error(&last_err) {
                        return Err(last_err);
                    }
                    tracing::debug!(
                        attempt = attempt + 1,
                        tries,
                        upstream = %upstream_url,
                        error = %last_err,
                        "upstream attempt failed; retrying"
                    );
                }
            }
        }
        Err(last_err)
    } else {
        let upstream_url = ordered
            .first()
            .map(String::as_str)
            .unwrap_or(&route.upstream);
        match forward_once(
            &parts,
            body,
            &forward_path,
            upstream_url,
            client_addr,
            route,
            pp,
            version,
            max_body,
            max_response_body,
            response_timeout,
            response_idle,
            request_id,
            dns_cache,
            refresh,
            false,
        )
        .await
        {
            Ok(resp) => {
                note_passive_success(route, health, upstream_url);
                Ok(resp)
            }
            Err(e) => {
                note_passive_error(route, health, upstream_url, &e);
                Err(e)
            }
        }
    }
}

fn is_passive_failure(e: &ProxyError) -> bool {
    matches!(
        e,
        ProxyError::Io(_)
            | ProxyError::Hyper(_)
            | ProxyError::Timeout
            | ProxyError::Tls(_)
            | ProxyError::UpstreamGateway(_)
    )
}

fn note_passive_success(route: &RouteMatch, health: &UpstreamHealth, upstream: &str) {
    if !route.upstream_health_passive {
        return;
    }
    health.observe(
        upstream,
        true,
        route.upstream_health_fail_threshold,
        route.upstream_health_recover_threshold,
    );
}

fn note_passive_error(
    route: &RouteMatch,
    health: &UpstreamHealth,
    upstream: &str,
    err: &ProxyError,
) {
    if !route.upstream_health_passive || !is_passive_failure(err) {
        return;
    }
    health.observe(
        upstream,
        false,
        route.upstream_health_fail_threshold,
        route.upstream_health_recover_threshold,
    );
}

fn is_retryable_proxy_error(e: &ProxyError) -> bool {
    matches!(
        e,
        ProxyError::Io(_)
            | ProxyError::Hyper(_)
            | ProxyError::Timeout
            | ProxyError::Tls(_)
            | ProxyError::UpstreamGateway(_)
    )
}

async fn collect_limited_body<B>(body: B, max_body: usize) -> Result<Bytes, ProxyError>
where
    B: Body,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let mut out = BytesMut::new();
    let mut body = std::pin::pin!(body);
    while let Some(frame) = body.as_mut().frame().await {
        let frame = frame.map_err(|e| ProxyError::Hyper(e.to_string()))?;
        if let Ok(mut data) = frame.into_data() {
            use bytes::Buf;
            let n = data.remaining();
            if n == 0 {
                continue;
            }
            if out.len().saturating_add(n) > max_body {
                return Err(ProxyError::BodyTooLarge);
            }
            out.extend_from_slice(data.copy_to_bytes(n).as_ref());
        }
    }
    Ok(out.freeze())
}

#[allow(clippy::too_many_arguments)]
async fn forward_once<B>(
    parts: &http::request::Parts,
    body: B,
    forward_path: &str,
    upstream_url: &str,
    client_addr: SocketAddr,
    route: &RouteMatch,
    pp: &ProxyProtocolConfig,
    version: ProxyVersion,
    max_body: usize,
    max_response_body: usize,
    response_timeout: Duration,
    response_idle: Duration,
    request_id: RequestIdFwd<'_>,
    dns_cache: &DnsCache,
    refresh: Duration,
    abandon_gateway: bool,
) -> Result<Response<ForwardBody>, ProxyError>
where
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let upstream_base: Uri = upstream_url
        .parse()
        .map_err(|_| ProxyError::BadUpstream(upstream_url.to_string()))?;
    let scheme = upstream_base.scheme_str().unwrap_or("http");
    let use_tls = scheme.eq_ignore_ascii_case("https");
    let authority = upstream_base
        .authority()
        .ok_or_else(|| ProxyError::BadUpstream(upstream_url.to_string()))?
        .clone();
    let host = authority.host();
    let port = authority
        .port_u16()
        .unwrap_or(if use_tls { 443 } else { 80 });

    let stream =
        connect_pinned_upstream(host, port, &route.upstream_allowlist, dns_cache, refresh).await?;

    // Plain HTTP upstream: optional PROXY framing, then HTTP.
    // HTTPS / mTLS: ClientHello must be first on the wire — skip outbound PROXY.
    if use_tls {
        if !matches!(version, ProxyVersion::Off) {
            tracing::debug!(
                outbound = %pp.outbound,
                "skipping outbound PROXY for https upstream (TLS handshake first)"
            );
        }
        let client_cfg = build_upstream_client_config(&UpstreamTlsPaths {
            cert: &route.upstream_mtls_cert,
            key: &route.upstream_mtls_key,
            ca: &route.upstream_mtls_ca,
        })
        .map_err(|e| ProxyError::Tls(e.to_string()))?;
        let connector = TlsConnector::from(client_cfg);
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|e| ProxyError::Tls(format!("invalid SNI host `{host}`: {e}")))?;
        let tls = connector
            .connect(server_name, stream)
            .await
            .map_err(|e| ProxyError::Tls(e.to_string()))?;
        exchange_http(
            tls,
            parts,
            forward_path,
            &authority,
            body,
            max_body,
            max_response_body,
            response_timeout,
            response_idle,
            request_id,
            abandon_gateway,
        )
        .await
    } else {
        let mut stream = stream;
        let local = stream.local_addr()?;
        match version {
            ProxyVersion::Off => {}
            ProxyVersion::V1 => {
                let hdr = encode_proxy_v1(client_addr, local);
                stream.write_all(&hdr).await?;
            }
            ProxyVersion::V2 => {
                let hdr = encode_proxy_v2(client_addr, local);
                stream.write_all(&hdr).await?;
            }
        }
        exchange_http(
            stream,
            parts,
            forward_path,
            &authority,
            body,
            max_body,
            max_response_body,
            response_timeout,
            response_idle,
            request_id,
            abandon_gateway,
        )
        .await
    }
}

async fn write_chunked_request<S, B>(
    stream: &mut S,
    parts: &http::request::Parts,
    forward_path: &str,
    authority: &http::uri::Authority,
    body: B,
    max_body: usize,
    request_id: RequestIdFwd<'_>,
) -> Result<(), ProxyError>
where
    S: AsyncWrite + Unpin,
    B: Body,
    B::Error: std::error::Error,
{
    let bodyless = is_bodyless_request(parts, &body);
    let nominated = connection_nominated_headers(&parts.headers);

    let method = parts.method.as_str();
    let mut out = format!("{method} {forward_path} HTTP/1.1\r\n");
    out.push_str(&format!("Host: {authority}\r\n"));
    out.push_str("Connection: close\r\n");
    if !bodyless {
        out.push_str("Transfer-Encoding: chunked\r\n");
    }
    for (name, value) in parts.headers.iter() {
        let n = name.as_str();
        if n.eq_ignore_ascii_case("host")
            || n.eq_ignore_ascii_case("content-length")
            || is_standard_hop_by_hop(n)
            || nominated.iter().any(|h| n.eq_ignore_ascii_case(h))
        {
            continue;
        }
        // Drop inbound copy of the correlation header; we re-inject a sanitized value.
        if let Some((hdr, _)) = request_id {
            if n.eq_ignore_ascii_case(hdr) {
                continue;
            }
        }
        if let Ok(v) = value.to_str() {
            out.push_str(n);
            out.push_str(": ");
            out.push_str(v);
            out.push_str("\r\n");
        }
    }
    if let Some((hdr, id)) = request_id {
        out.push_str(hdr);
        out.push_str(": ");
        out.push_str(id);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes()).await?;

    if bodyless {
        return Ok(());
    }

    let mut seen = 0usize;
    let mut body = std::pin::pin!(body);
    while let Some(frame) = body.as_mut().frame().await {
        let frame = frame.map_err(|e| ProxyError::Hyper(e.to_string()))?;
        if let Ok(mut data) = frame.into_data() {
            use bytes::Buf;
            let n = data.remaining();
            if n == 0 {
                continue;
            }
            if seen.saturating_add(n) > max_body {
                return Err(ProxyError::BodyTooLarge);
            }
            seen += n;
            let chunk = data.copy_to_bytes(n);
            let header = format!("{n:x}\r\n");
            stream.write_all(header.as_bytes()).await?;
            stream.write_all(&chunk).await?;
            stream.write_all(b"\r\n").await?;
        }
    }
    stream.write_all(b"0\r\n\r\n").await?;
    Ok(())
}

/// How to read the upstream response body after headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpstreamBodyMode {
    ContentLength(usize),
    Chunked,
    UntilEof,
}

fn parse_status_and_headers(
    header_bytes: &[u8],
) -> Result<(u16, http::HeaderMap, UpstreamBodyMode), ProxyError> {
    let header_str =
        std::str::from_utf8(header_bytes).map_err(|e| ProxyError::Hyper(e.to_string()))?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ProxyError::Hyper("missing status".into()))?;
    let mut parts = status_line.split_whitespace();
    let _version = parts.next();
    let code: u16 = parts
        .next()
        .ok_or_else(|| ProxyError::Hyper("missing status code".into()))?
        .parse()
        .map_err(|e| ProxyError::Hyper(format!("{e}")))?;

    let mut raw_pairs: Vec<(&str, &str)> = Vec::new();
    let mut nominated: Vec<String> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("connection") {
                for tok in v.split(',') {
                    let t = tok.trim();
                    if !t.is_empty() {
                        nominated.push(t.to_ascii_lowercase());
                    }
                }
            }
            raw_pairs.push((k, v));
        }
    }

    let mut headers = http::HeaderMap::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for (k, v) in raw_pairs {
        if k.eq_ignore_ascii_case("transfer-encoding") {
            // RFC 9112: TE takes precedence over Content-Length.
            if v.to_ascii_lowercase()
                .split(',')
                .any(|t| t.trim() == "chunked")
            {
                chunked = true;
            }
            continue;
        }
        if is_standard_hop_by_hop(k) || nominated.iter().any(|h| k.eq_ignore_ascii_case(h)) {
            continue;
        }
        if k.eq_ignore_ascii_case("content-length") {
            content_length = v.parse().ok();
            continue; // decide after TE; only forward when not chunked
        }
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(k.as_bytes()),
            http::HeaderValue::from_str(v),
        ) {
            headers.append(name, value);
        }
    }

    let mode = if chunked {
        UpstreamBodyMode::Chunked
    } else if let Some(cl) = content_length {
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(b"content-length"),
            http::HeaderValue::from_str(&cl.to_string()),
        ) {
            headers.insert(name, value);
        }
        UpstreamBodyMode::ContentLength(cl)
    } else {
        UpstreamBodyMode::UntilEof
    };
    Ok((code, headers, mode))
}

fn parse_chunk_size_line(line: &[u8]) -> Result<usize, std::io::Error> {
    let line = std::str::from_utf8(line).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("chunk size utf8: {e}"),
        )
    })?;
    let hex = line.split(';').next().unwrap_or(line).trim();
    usize::from_str_radix(hex, 16).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid chunk size `{hex}`: {e}"),
        )
    })
}

/// Buffered reader over leftover + TCP for response header & body framing.
struct BodyBuf<S> {
    stream: S,
    buf: BytesMut,
}

impl<S: AsyncRead + Unpin> BodyBuf<S> {
    fn new(stream: S, leftover: Bytes) -> Self {
        let mut buf = BytesMut::new();
        if !leftover.is_empty() {
            buf.extend_from_slice(&leftover);
        }
        Self { stream, buf }
    }

    async fn fill(&mut self) -> std::io::Result<usize> {
        let mut tmp = [0u8; 16 * 1024];
        let n = self.stream.read(&mut tmp).await?;
        if n > 0 {
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }

    async fn read_header_head(&mut self, max_header_bytes: usize) -> Result<Vec<u8>, ProxyError> {
        loop {
            if let Some(pos) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                if pos > max_header_bytes {
                    return Err(ProxyError::Hyper(
                        "upstream response headers too large".into(),
                    ));
                }
                let header = self.buf.split_to(pos).to_vec();
                let _ = self.buf.split_to(4);
                return Ok(header);
            }
            if self.buf.len() > max_header_bytes {
                return Err(ProxyError::Hyper(
                    "upstream response headers too large".into(),
                ));
            }
            let mut tmp = [0u8; 512];
            let n = self.stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(ProxyError::Hyper("incomplete upstream response".into()));
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn read_until_crlf(&mut self) -> std::io::Result<Bytes> {
        loop {
            if let Some(pos) = self.buf.windows(2).position(|w| w == b"\r\n") {
                if pos > MAX_CHUNK_LINE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "chunk line exceeds maximum length",
                    ));
                }
                let line = self.buf.split_to(pos).freeze();
                let _ = self.buf.split_to(2);
                return Ok(line);
            }
            if self.buf.len() > MAX_CHUNK_LINE_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "chunk line exceeds maximum length",
                ));
            }
            if self.fill().await? == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof before CRLF",
                ));
            }
        }
    }

    async fn read_exact(&mut self, n: usize) -> std::io::Result<Bytes> {
        while self.buf.len() < n {
            if self.fill().await? == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof in body",
                ));
            }
        }
        Ok(self.buf.split_to(n).freeze())
    }

    async fn read_some(&mut self, max: usize) -> std::io::Result<Option<Bytes>> {
        if self.buf.is_empty() && self.fill().await? == 0 {
            return Ok(None);
        }
        let n = self.buf.len().min(max);
        Ok(Some(self.buf.split_to(n).freeze()))
    }
}

fn response_oversize(seen: usize, add: usize, max_body: usize) -> bool {
    max_body != usize::MAX && seen.saturating_add(add) > max_body
}

async fn idle_read<T, E, F>(idle: Duration, fut: F) -> std::io::Result<T>
where
    F: std::future::Future<Output = Result<T, E>>,
    E: Into<std::io::Error>,
{
    match tokio::time::timeout(idle, fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "upstream response idle timeout",
        )),
    }
}

async fn pump_response_body<S: AsyncRead + Unpin + Send + 'static>(
    mut br: BodyBuf<S>,
    mode: UpstreamBodyMode,
    max_body: usize,
    idle: Duration,
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
) {
    match mode {
        UpstreamBodyMode::Chunked => {
            if let Err(e) = pump_chunked_body(&mut br, max_body, idle, tx).await {
                let _ = tx.send(Err(e)).await;
            }
        }
        UpstreamBodyMode::ContentLength(cl) => {
            if let Err(e) = pump_content_length_body(&mut br, cl, max_body, idle, tx).await {
                let _ = tx.send(Err(e)).await;
            }
        }
        UpstreamBodyMode::UntilEof => {
            if let Err(e) = pump_until_eof_body(&mut br, max_body, idle, tx).await {
                let _ = tx.send(Err(e)).await;
            }
        }
    }
}

async fn pump_chunked_body<S: AsyncRead + Unpin>(
    br: &mut BodyBuf<S>,
    max_body: usize,
    idle: Duration,
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
) -> std::io::Result<()> {
    let mut seen = 0usize;
    loop {
        let size_line = idle_read(idle, br.read_until_crlf()).await?;
        let size = parse_chunk_size_line(&size_line)?;
        if size == 0 {
            // Trailers: read header lines until empty line.
            loop {
                let trailer = idle_read(idle, br.read_until_crlf()).await?;
                if trailer.is_empty() {
                    break;
                }
            }
            return Ok(());
        }
        if response_oversize(seen, size, max_body) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response body exceeds limit",
            ));
        }
        let mut remaining = size;
        while remaining > 0 {
            let want = remaining.min(16 * 1024);
            let Some(piece) = idle_read(idle, br.read_some(want)).await? else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof in chunk data",
                ));
            };
            remaining -= piece.len();
            seen += piece.len();
            if !piece.is_empty() && tx.send(Ok(piece)).await.is_err() {
                return Ok(());
            }
        }
        let crlf = idle_read(idle, br.read_exact(2)).await?;
        if crlf.as_ref() != b"\r\n" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing CRLF after chunk data",
            ));
        }
    }
}

async fn pump_content_length_body<S: AsyncRead + Unpin>(
    br: &mut BodyBuf<S>,
    content_length: usize,
    max_body: usize,
    idle: Duration,
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
) -> std::io::Result<()> {
    if response_oversize(0, content_length, max_body) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "response body exceeds limit",
        ));
    }
    let mut seen = 0usize;
    while seen < content_length {
        let want = (content_length - seen).min(16 * 1024);
        let Some(chunk) = idle_read(idle, br.read_some(want)).await? else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof before Content-Length",
            ));
        };
        seen += chunk.len();
        if tx.send(Ok(chunk)).await.is_err() {
            return Ok(());
        }
    }
    Ok(())
}

async fn pump_until_eof_body<S: AsyncRead + Unpin>(
    br: &mut BodyBuf<S>,
    max_body: usize,
    idle: Duration,
    tx: &tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
) -> std::io::Result<()> {
    let mut seen = 0usize;
    loop {
        let Some(chunk) = idle_read(idle, br.read_some(16 * 1024)).await? else {
            return Ok(());
        };
        if response_oversize(seen, chunk.len(), max_body) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response body exceeds limit",
            ));
        }
        seen += chunk.len();
        if tx.send(Ok(chunk)).await.is_err() {
            return Ok(());
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn exchange_http<S, B>(
    mut stream: S,
    parts: &http::request::Parts,
    forward_path: &str,
    authority: &http::uri::Authority,
    body: B,
    max_body: usize,
    max_response_body: usize,
    response_timeout: Duration,
    response_idle: Duration,
    request_id: RequestIdFwd<'_>,
    abandon_gateway: bool,
) -> Result<Response<ForwardBody>, ProxyError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    write_chunked_request(
        &mut stream,
        parts,
        forward_path,
        authority,
        body,
        max_body,
        request_id,
    )
    .await?;

    let mut br = BodyBuf::new(stream, Bytes::new());
    let (code, headers, mut mode) = {
        let mut interim_count = 0usize;
        loop {
            // Cap header block similarly to request header limits (16 KiB default).
            let header_bytes =
                match tokio::time::timeout(response_timeout, br.read_header_head(16_384)).await {
                    Ok(r) => r?,
                    Err(_) => return Err(ProxyError::Timeout),
                };
            let parsed = parse_status_and_headers(&header_bytes)?;
            if (100..200).contains(&parsed.0) && parsed.0 != 101 {
                interim_count += 1;
                if interim_count > MAX_INTERIM_RESPONSES {
                    return Err(ProxyError::Hyper(
                        "too many interim 1xx upstream responses".into(),
                    ));
                }
                continue;
            }
            break parsed;
        }
    };

    // Retryable transport-class gateway statuses before any body reaches the client.
    if abandon_gateway && matches!(code, 502..=504) {
        return Err(ProxyError::UpstreamGateway(code));
    }

    // RFC 9110: responses to HEAD, 204, 304, and 1xx have no message body.
    if parts.method == Method::HEAD || code == 204 || code == 304 || (100..200).contains(&code) {
        mode = UpstreamBodyMode::ContentLength(0);
    }

    if let UpstreamBodyMode::ContentLength(cl) = mode {
        if response_oversize(0, cl, max_response_body) {
            return Err(ProxyError::BodyTooLarge);
        }
    }

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(8);
    if !matches!(mode, UpstreamBodyMode::ContentLength(0)) {
        tokio::spawn(async move {
            // Overall response_timeout still caps the whole pump; idle caps gaps.
            // On timeout, explicitly push an error so downstream does NOT see a truncated 200 OK.
            if tokio::time::timeout(
                response_timeout,
                pump_response_body(br, mode, max_response_body, response_idle, &tx),
            )
            .await
            .is_err()
            {
                let _ = tx
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "upstream response timeout",
                    )))
                    .await;
            }
        });
    } else {
        drop(tx);
    }

    let mut builder = Response::builder().status(code);
    for (k, v) in headers.iter() {
        builder = builder.header(k, v);
    }
    builder
        .body(box_upstream_body(UpstreamChanBody { rx }))
        .map_err(|e| ProxyError::Hyper(e.to_string()))
}

/// Resolve `host:port` (cached), apply optional IP/hostname pin, connect.
pub(super) async fn connect_pinned_upstream(
    host: &str,
    port: u16,
    allowlist: &[String],
    dns_cache: &DnsCache,
    refresh: Duration,
) -> Result<TcpStream, ProxyError> {
    let resolved = dns_cache
        .resolve_host_addrs(host, port, refresh)
        .await
        .map_err(ProxyError::Io)?;
    if resolved.is_empty() {
        return Err(ProxyError::UpstreamNotAllowed(format!(
            "no addresses for {host}:{port}"
        )));
    }

    let pin = expand_allowlist(allowlist, dns_cache, refresh).await;
    if matches!(
        &pin,
        ExpandedPin::Restricted { cidrs, host_ips }
            if cidrs.is_empty() && host_ips.is_empty()
    ) {
        return Err(ProxyError::UpstreamNotAllowed(format!(
            "allowlist {allowlist:?} resolved empty (fail-closed) for {host}:{port}"
        )));
    }

    let candidates = filter_pinned_addrs_expanded(&resolved, &pin);
    if candidates.is_empty() {
        let ips: Vec<String> = resolved.iter().map(|a| a.ip().to_string()).collect();
        return Err(ProxyError::UpstreamNotAllowed(format!(
            "resolved [{ips}] not in allowlist {allowlist:?} for {host}:{port}",
            ips = ips.join(", ")
        )));
    }

    let mut last_err: Option<std::io::Error> = None;
    for addr in candidates {
        match TcpStream::connect(addr).await {
            Ok(stream) => {
                // Fail-closed: always verify connected peer IP against pin.
                let peer = stream.peer_addr().map_err(ProxyError::Io)?;
                if !ip_allowed_by_pin(peer.ip(), &pin) {
                    return Err(ProxyError::UpstreamNotAllowed(format!(
                        "connected peer {} rejected by pin",
                        peer.ip()
                    )));
                }
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(ProxyError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::other("all pinned upstream connects failed")
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use tokio::io::DuplexStream;

    #[tokio::test]
    async fn chunked_request_and_streamed_response() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            // Read request until end chunk.
            loop {
                let n = server.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(5).any(|w| w == b"0\r\n\r\n") {
                    break;
                }
            }
            assert!(
                std::str::from_utf8(&buf)
                    .unwrap()
                    .contains("Transfer-Encoding: chunked"),
                "request should be chunked"
            );
            assert!(
                buf.windows(9).any(|w| w == b"stream-me")
                    || buf.windows(9).any(|w| w == b"9\r\nstre")
            );
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong";
            server.write_all(resp).await.unwrap();
        });

        let parts = Request::builder()
            .method("POST")
            .uri("http://example/x")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let body = Full::new(Bytes::from_static(b"stream-me"));
        let resp = exchange_http(
            client,
            &parts,
            "/x",
            &"example".parse().unwrap(),
            body,
            1024,
            1024,
            Duration::from_secs(30),
            Duration::from_secs(30),
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 200);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"pong");
    }

    #[tokio::test]
    async fn oversize_request_body_fail_closed() {
        let (client, _server): (DuplexStream, DuplexStream) = tokio::io::duplex(1024);
        let parts = Request::builder()
            .method("POST")
            .uri("http://example/x")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let body = Full::new(Bytes::from(vec![b'x'; 64]));
        let err = exchange_http(
            client,
            &parts,
            "/x",
            &"example".parse().unwrap(),
            body,
            16,
            16,
            Duration::from_secs(30),
            Duration::from_secs(30),
            None,
            false,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ProxyError::BodyTooLarge));
    }

    #[tokio::test]
    async fn decodes_upstream_chunked_response() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = server.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            assert!(
                !std::str::from_utf8(&buf)
                    .unwrap()
                    .contains("Transfer-Encoding: chunked"),
                "bodyless GET should not send Transfer-Encoding: chunked"
            );
            // Multi-chunk + trailer; payload must decode to "hello-world".
            let resp = b"HTTP/1.1 200 OK\r\n\
Transfer-Encoding: chunked\r\n\
\r\n\
5\r\nhello\r\n\
6\r\n-world\r\n\
0\r\n\
X-Trailer: 1\r\n\
\r\n";
            server.write_all(resp).await.unwrap();
        });

        let parts = Request::builder()
            .method("GET")
            .uri("http://example/x")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let body = Full::new(Bytes::new());
        let resp = exchange_http(
            client,
            &parts,
            "/x",
            &"example".parse().unwrap(),
            body,
            1024,
            1024,
            Duration::from_secs(30),
            Duration::from_secs(30),
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(resp.headers().get("transfer-encoding").is_none());
        assert!(resp.headers().get("content-length").is_none());
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"hello-world");
    }

    #[tokio::test]
    async fn chunked_response_oversize_fail_closed() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = server.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let resp = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Transfer-Encoding: chunked\r\n",
                "\r\n",
                "20\r\n",
                "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n",
                "0\r\n\r\n",
            );
            server.write_all(resp.as_bytes()).await.unwrap();
        });

        let parts = Request::builder()
            .method("GET")
            .uri("http://example/x")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let body = Full::new(Bytes::new());
        let resp = exchange_http(
            client,
            &parts,
            "/x",
            &"example".parse().unwrap(),
            body,
            16,
            16,
            Duration::from_secs(30),
            Duration::from_secs(30),
            None,
            false,
        )
        .await
        .unwrap();
        let err = resp.into_body().collect().await.unwrap_err();
        assert!(
            err.to_string().contains("exceeds limit"),
            "unexpected err: {err}"
        );
    }

    #[tokio::test]
    async fn abandon_gateway_status_for_retry() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = server.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            server
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let parts = Request::builder()
            .method("GET")
            .uri("http://example/x")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        let err = exchange_http(
            client,
            &parts,
            "/x",
            &"example".parse().unwrap(),
            Full::new(Bytes::new()),
            1024,
            1024,
            Duration::from_secs(30),
            Duration::from_secs(30),
            None,
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ProxyError::UpstreamGateway(503)));
    }

    #[test]
    fn parse_detects_chunked_mode() {
        let (code, headers, mode) = parse_status_and_headers(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 99\r\nX-A: 1",
        )
        .unwrap();
        assert_eq!(code, 200);
        assert!(matches!(mode, UpstreamBodyMode::Chunked));
        assert!(headers.get("content-length").is_none());
        assert!(headers.get("x-a").is_some());
    }

    #[test]
    fn parse_strips_connection_nominated_hop_by_hop_headers() {
        let (_, headers, _) = parse_status_and_headers(
            b"HTTP/1.1 200 OK\r\nConnection: keep-alive, X-Custom-Hop\r\nKeep-Alive: timeout=5\r\nX-Custom-Hop: secret\r\nX-End-To-End: ok",
        )
        .unwrap();
        assert!(headers.get("keep-alive").is_none());
        assert!(headers.get("x-custom-hop").is_none());
        assert_eq!(headers.get("x-end-to-end").unwrap(), "ok");
    }
}
