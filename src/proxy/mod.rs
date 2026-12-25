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
//! HTTP reverse-proxy core (HTTP/1.1 + HTTP/2 capable via hyper).

mod forward;
mod passthrough;
mod pool;
mod proxy_protocol;
mod request_id;
mod router;
mod security_headers;
mod upstream_mtls;
mod upstream_pin;

pub use forward::{proxy_request, BoxError, ForwardBody, ProxyError, RequestIdFwd};
pub use passthrough::{
    maybe_passthrough, peek_client_hello, HelloKind, HelloPeek, PassthroughAction, PassthroughGate,
    PASSTHROUGH_HELLO_MAX, PASSTHROUGH_HELLO_TIMEOUT,
};
pub use pool::{
    configured_upstreams, method_retryable, ordered_attempts, pool_members, run_health_loop,
    UpstreamHealth, DEFAULT_RETRY_METHODS,
};
pub use proxy_protocol::{
    accept_with_inbound_proxy, accept_with_inbound_proxy_placement, apply_inbound_after_tls,
    encode_proxy_v1, encode_proxy_v2, inbound_on_plaintext, inbound_on_tls, inbound_proxy_trusted,
    probe_inbound_proxy_reader, PrefixedIo, PrefixedStream, ProxyRejectReason, ProxyVersion,
    PROXY_V2_SIG,
};
pub use request_id::{
    generate_request_id, http_headers_complete, resolve_request_id, resolve_request_id_from_raw,
    sanitize_request_id, valid_header_name, DEFAULT_REQUEST_ID_HEADER, MAX_REQUEST_ID_LEN,
};
pub use router::{resolve_route, RouteMatch};
pub use security_headers::{
    append_security_headers_raw, apply_fixed_response_headers, apply_security_headers,
    is_safe_header_value,
};
pub use upstream_mtls::{build_upstream_client_config, UpstreamTlsPaths};
pub use upstream_pin::{
    expand_allowlist, filter_pinned_addrs, filter_pinned_addrs_expanded, ip_allowed_by_pin,
    upstream_ip_allowed, DnsCache, ExpandedPin, DEFAULT_DNS_REFRESH_SECS,
};

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::audit::AuditSink;
use crate::config::SedatConfig;
use crate::embed;
use crate::limits::{BanLifecycle, ConnectionGuard, Limiter, RateOutcome};
use crate::DEFAULT_404_HTML;

/// Shared runtime state for the proxy.
#[derive(Clone)]
pub struct ProxyState {
    /// Hot-swappable config.
    pub config: Arc<ArcSwap<SedatConfig>>,
    /// Edge limits.
    pub limiter: Arc<Limiter>,
    /// JSONL audit sink (may be disabled).
    pub audit: AuditSink,
    /// Cached DNS for upstream hosts and hostname pins (P12.5).
    pub dns_cache: DnsCache,
    /// Upstream pool health + RR counters (S-03 / S-04).
    pub upstream_health: Arc<UpstreamHealth>,
    /// Per-SNI cap for spliced passthrough connections.
    pub passthrough_gate: Arc<PassthroughGate>,
}

impl ProxyState {
    /// Build from config (opens audit file when `logging.audit_jsonl` is set).
    pub fn new(config: SedatConfig) -> Self {
        let audit = match AuditSink::from_logging(
            &config.logging.audit_jsonl,
            config.logging.audit_jsonl_max_bytes,
            config.logging.audit_jsonl_max_age_secs,
        ) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "audit jsonl open failed; audit disabled");
                AuditSink::disabled()
            }
        };
        Self::with_audit(config, audit)
    }

    /// Build with an explicit audit sink (shared with admin).
    pub fn with_audit(config: SedatConfig, audit: AuditSink) -> Self {
        let share = match crate::limits::BanShareStore::try_from_limits(&config.limits) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "ban share disabled (config)");
                None
            }
        };
        if let Some(ref s) = share {
            info!(path = %s.path().display(), "ban share enabled (P12.6)");
        }
        let limiter = Limiter::new_with_share(config.limits.clone(), share);
        Self {
            config: Arc::new(ArcSwap::from_pointee(config)),
            limiter,
            audit,
            dns_cache: DnsCache::new(),
            upstream_health: Arc::new(UpstreamHealth::new()),
            passthrough_gate: Arc::new(PassthroughGate::new()),
        }
    }
}

fn attach_request_id(
    mut resp: Response<BoxBody>,
    header_name: &str,
    rid: Option<&str>,
) -> Response<BoxBody> {
    if let Some(id) = rid {
        if let (Ok(name), Ok(value)) = (
            http::HeaderName::from_bytes(header_name.as_bytes()),
            http::HeaderValue::from_str(id),
        ) {
            resp.headers_mut().insert(name, value);
        }
    }
    resp
}

/// Request-id + edge security headers for any client-visible response.
fn finalize_client_response(
    resp: Response<BoxBody>,
    cfg: &SedatConfig,
    rid: Option<&str>,
    on_tls: bool,
) -> Response<BoxBody> {
    let mut resp = attach_request_id(resp, &cfg.logging.request_id_header, rid);
    apply_security_headers(&mut resp, &cfg.security_headers, on_tls);
    resp
}

/// Pre-hyper HTTP/1 early reject: response header + JSONL + tracing with request_id.
#[allow(clippy::too_many_arguments)]
async fn write_early_http_deny(
    stream: &mut PrefixedStream,
    state: &ProxyState,
    cfg: &SedatConfig,
    peer: SocketAddr,
    header_block: &[u8],
    status: StatusCode,
    reason: &str,
    body: &str,
) {
    use tokio::io::AsyncWriteExt;

    let rid = resolve_request_id_from_raw(
        header_block,
        cfg.logging.request_id,
        &cfg.logging.request_id_header,
    );
    state.audit.emit_proxy_deny(
        reason,
        status.as_u16(),
        &peer.to_string(),
        rid.as_deref(),
        None,
        None,
    );
    maybe_ban_on_attack(state, cfg, peer, rid.as_deref(), reason);
    warn!(
        request_id = rid.as_deref().unwrap_or("-"),
        %peer,
        reason,
        status = status.as_u16(),
        "early HTTP reject"
    );

    let reason_phrase = status.canonical_reason().unwrap_or("Error");
    let mut resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n",
        status.as_u16(),
        reason_phrase,
        body.len()
    );
    if let Some(ref id) = rid {
        resp.push_str(&format!("{}: {id}\r\n", cfg.logging.request_id_header));
    }
    // Early deny runs on the plaintext accept path today.
    append_security_headers_raw(&mut resp, &cfg.security_headers, false);
    resp.push_str("\r\n");
    resp.push_str(body);
    let _ = stream.write_all(resp.as_bytes()).await;
}

/// Reasons that count as attack-class for fail2ban-like IP bans.
fn is_attack_deny_reason(reason: &str) -> bool {
    matches!(
        reason,
        "smuggling"
            | "header_bomb"
            | "path_traversal"
            | "absolute_uri_host_mismatch"
            | "sni_host_mismatch"
    )
}

/// Classify a request whose Host differs from the TLS SNI. Both cases get 421.
///
/// Browsers reuse an open HTTP/2 or HTTP/3 connection for another name that the
/// certificate covers (RFC 9113 section 9.1.1) and retry on a new connection
/// after 421. When SeDat serves both names, that is not an attack, so the
/// reason must stay out of [`is_attack_deny_reason`]: a ban would turn the
/// retry into a 403.
fn sni_mismatch_reason(cfg: &SedatConfig, sni: &str, host: &str) -> &'static str {
    let is_route = |name: &str| {
        cfg.routes
            .hosts
            .iter()
            .any(|h| h.host.eq_ignore_ascii_case(name))
    };
    // A passthrough name never terminates TLS here, so it can only be the Host.
    let is_passthrough = |name: &str| {
        cfg.passthrough
            .iter()
            .any(|p| p.sni.eq_ignore_ascii_case(name))
    };
    if is_route(sni) && (is_route(host) || is_passthrough(host)) {
        "misdirected_known_host"
    } else {
        "sni_host_mismatch"
    }
}

fn maybe_ban_on_attack(
    state: &ProxyState,
    cfg: &SedatConfig,
    peer: SocketAddr,
    rid: Option<&str>,
    reason: &str,
) {
    if !is_attack_deny_reason(reason) {
        return;
    }
    if let Some(life) = state.limiter.note_attack(peer.ip(), &cfg.limits) {
        match life {
            crate::limits::BanLifecycle::Applied {
                duration_secs,
                strikes,
            } => {
                warn!(
                    request_id = rid.unwrap_or("-"),
                    %peer,
                    reason,
                    duration_secs,
                    strikes,
                    "temporary IP ban applied (attack)"
                );
                state
                    .audit
                    .emit_ip_ban(&peer.to_string(), rid, duration_secs, strikes);
            }
            other => {
                let _ = other;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn deny_response(
    state: &ProxyState,
    cfg: &SedatConfig,
    peer: SocketAddr,
    rid: Option<&str>,
    reason: &str,
    status: StatusCode,
    body: &str,
    host: Option<&str>,
    path: Option<&str>,
    on_tls: bool,
) -> Response<BoxBody> {
    state
        .audit
        .emit_proxy_deny(reason, status.as_u16(), &peer.to_string(), rid, host, path);
    maybe_ban_on_attack(state, cfg, peer, rid, reason);
    finalize_client_response(html_response(status, body), cfg, rid, on_tls)
}

type BoxBody = ForwardBody;

fn full_body(data: impl Into<Bytes>) -> BoxBody {
    Full::new(data.into())
        .map_err(|never: Infallible| -> BoxError { match never {} })
        .boxed()
}

/// Build a simple HTML/text response.
pub fn html_response(status: StatusCode, body: &str) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header(hyper::header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(full_body(body.to_owned()))
        .expect("response")
}

/// Reject obvious HTTP request-smuggling shapes (CL + TE together or conflicting CLs).
fn has_smuggling_headers<B>(req: &Request<B>) -> bool {
    let has_te = req
        .headers()
        .keys()
        .any(|k| k.as_str().eq_ignore_ascii_case("transfer-encoding"));
    let mut first_cl: Option<&str> = None;
    let mut has_cl = false;
    for v in req.headers().get_all(hyper::header::CONTENT_LENGTH) {
        has_cl = true;
        let Ok(s) = v.to_str() else {
            return true;
        };
        for part in s.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return true;
            }
            match first_cl {
                None => first_cl = Some(trimmed),
                Some(prev) if prev != trimmed => return true,
                Some(_) => {}
            }
        }
    }
    has_te && has_cl
}

/// Scan raw HTTP/1 header block for CL+TE, conflicting duplicate CLs, or obfuscated header names.
#[must_use]
pub fn raw_http_headers_smuggling(buf: &[u8]) -> bool {
    let end = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| buf.windows(2).position(|w| w == b"\n\n").map(|i| i + 2))
        .unwrap_or(buf.len());
    let text = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
    let mut cl_first: Option<String> = None;
    let mut has_cl = false;
    let mut has_te = false;
    for raw_line in text.split('\n').skip(1) {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        let Some((name_raw, val_raw)) = line.split_once(':') else {
            continue;
        };
        let name_trimmed = name_raw.trim();
        let has_obs_space = name_raw != name_trimmed;
        if name_trimmed == "content-length" {
            if has_obs_space {
                return true;
            }
            has_cl = true;
            for part in val_raw.split(',') {
                let v = part.trim();
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return true;
                }
                match &cl_first {
                    None => cl_first = Some(v.to_string()),
                    Some(prev) if prev != v => return true,
                    Some(_) => {}
                }
            }
        } else if name_trimmed == "transfer-encoding" {
            if has_obs_space {
                return true;
            }
            has_te = true;
        }
    }
    has_cl && has_te
}

/// Read until end of HTTP/1 headers (or `max` bytes), for pre-hyper smuggling checks.
async fn read_http_header_block(
    stream: &mut PrefixedStream,
    max: usize,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while buf.len() < max {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.len() >= 4 && buf[buf.len() - 4..] == *b"\r\n\r\n" {
            break;
        }
    }
    Ok(buf)
}

/// Handle a single HTTP request (HTTP/1.1, H2, or H3).
///
/// Infers `on_tls = tls_sni.is_some()`. Prefer [`handle_request_with_tls`] on TLS/QUIC
/// listeners where a client may connect without SNI (e.g. IP literal).
pub async fn handle_request<B>(
    req: Request<B>,
    peer: SocketAddr,
    state: ProxyState,
    tls_sni: Option<String>,
) -> Result<Response<BoxBody>, Infallible>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let on_tls = tls_sni.is_some();
    handle_request_with_tls(req, peer, state, on_tls, tls_sni).await
}

/// Handle a single HTTP request with an explicit transport TLS flag.
pub async fn handle_request_with_tls<B>(
    req: Request<B>,
    peer: SocketAddr,
    state: ProxyState,
    on_tls: bool,
    tls_sni: Option<String>,
) -> Result<Response<BoxBody>, Infallible>
where
    B: hyper::body::Body + Send + 'static,
    B::Data: Send,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let cfg = state.config.load_full();
    let rid = resolve_request_id(
        req.headers(),
        cfg.logging.request_id,
        &cfg.logging.request_id_header,
    );
    let rid_ref = rid.as_deref();
    let path = req.uri().path().to_string();

    let rate = state.limiter.check_rate(peer.ip(), &cfg.limits);
    if let Some(ref life) = rate.lifecycle {
        match life {
            BanLifecycle::Applied {
                duration_secs,
                strikes,
            } => {
                warn!(
                    request_id = rid_ref.unwrap_or("-"),
                    %peer,
                    duration_secs,
                    strikes,
                    "temporary IP ban applied"
                );
                state
                    .audit
                    .emit_ip_ban(&peer.to_string(), rid_ref, *duration_secs, *strikes);
            }
            BanLifecycle::Extended {
                duration_secs,
                previous_remaining_secs,
            } => {
                warn!(
                    request_id = rid_ref.unwrap_or("-"),
                    %peer,
                    duration_secs,
                    previous_remaining_secs,
                    "temporary IP ban extended"
                );
                state.audit.emit_ip_ban_extend(
                    &peer.to_string(),
                    rid_ref,
                    *duration_secs,
                    *previous_remaining_secs,
                );
            }
            BanLifecycle::Expired => {
                info!(
                    request_id = rid_ref.unwrap_or("-"),
                    %peer,
                    "temporary IP ban expired"
                );
                state.audit.emit_ip_unban(&peer.to_string(), rid_ref);
            }
        }
    }
    match rate.outcome {
        RateOutcome::Allow => {}
        RateOutcome::RateLimited => {
            return Ok(deny_response(
                &state,
                &cfg,
                peer,
                rid_ref,
                "rate_limit",
                StatusCode::TOO_MANY_REQUESTS,
                "<h1>429 Too Many Requests</h1>",
                None,
                Some(&path),
                on_tls,
            ));
        }
        RateOutcome::Banned => {
            return Ok(deny_response(
                &state,
                &cfg,
                peer,
                rid_ref,
                "ip_banned",
                StatusCode::FORBIDDEN,
                "<h1>403 Forbidden</h1><p>Temporarily banned</p>",
                None,
                Some(&path),
                on_tls,
            ));
        }
    }

    if has_smuggling_headers(&req) {
        return Ok(deny_response(
            &state,
            &cfg,
            peer,
            rid_ref,
            "smuggling",
            StatusCode::BAD_REQUEST,
            "<h1>400 Bad Request</h1><p>Transfer-Encoding and Content-Length conflict</p>",
            None,
            Some(&path),
            on_tls,
        ));
    }

    let header_bytes: usize = req
        .headers()
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_bytes().len())
        .sum();
    if header_bytes > state.limiter.max_header_bytes()
        || req.headers().len() > state.limiter.max_headers()
    {
        return Ok(deny_response(
            &state,
            &cfg,
            peer,
            rid_ref,
            "header_bomb",
            StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            "<h1>431 Request Header Fields Too Large</h1>",
            None,
            Some(&path),
            on_tls,
        ));
    }

    if let Some(auth) = req.uri().authority() {
        if req.method() != Method::CONNECT {
            let host_hdr = req
                .headers()
                .get(hyper::header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if !host_hdr.is_empty() {
                let hdr_host = hostname_only(host_hdr);
                let auth_host = auth.host();
                if !hdr_host.eq_ignore_ascii_case(auth_host) {
                    return Ok(deny_response(
                        &state,
                        &cfg,
                        peer,
                        rid_ref,
                        "absolute_uri_host_mismatch",
                        StatusCode::BAD_REQUEST,
                        "<h1>400 Bad Request</h1><p>Absolute-URI / Host mismatch</p>",
                        Some(host_hdr),
                        Some(&path),
                        on_tls,
                    ));
                }
            }
        }
    }

    if path.contains('\\') || path_has_traversal(&path) {
        return Ok(deny_response(
            &state,
            &cfg,
            peer,
            rid_ref,
            "path_traversal",
            StatusCode::BAD_REQUEST,
            "<h1>400 Bad Request</h1><p>Invalid path</p>",
            None,
            Some(&path),
            on_tls,
        ));
    }

    // HTTP/1.1: Host header. HTTP/2: often only :authority (uri.authority) — Chrome does this.
    let host = request_hostname(&req);
    if host.is_empty() {
        return Ok(deny_response(
            &state,
            &cfg,
            peer,
            rid_ref,
            "missing_host",
            StatusCode::BAD_REQUEST,
            "<h1>400 Bad Request</h1><p>Missing Host</p>",
            None,
            Some(&path),
            on_tls,
        ));
    }

    if let Some(ref sni) = tls_sni {
        if !sni.eq_ignore_ascii_case(&host) {
            return Ok(deny_response(
                &state,
                &cfg,
                peer,
                rid_ref,
                sni_mismatch_reason(&cfg, sni, &host),
                StatusCode::MISDIRECTED_REQUEST,
                "<h1>421 Misdirected Request</h1><p>SNI/Host mismatch</p>",
                Some(&host),
                Some(&path),
                on_tls,
            ));
        }
    }

    // Embedded docs are served only after Host + SNI validation and only for safe methods.
    if matches!(*req.method(), Method::GET | Method::HEAD) {
        if let Some(resp) = embed::maybe_serve(&cfg.embedded_docs, &path) {
            return Ok(finalize_client_response(resp, &cfg, rid_ref, on_tls));
        }
    }

    let Some(route) = resolve_route(&cfg.routes, &host, &path) else {
        return Ok(deny_response(
            &state,
            &cfg,
            peer,
            rid_ref,
            "unknown_host_or_path",
            StatusCode::NOT_FOUND,
            DEFAULT_404_HTML,
            Some(&host),
            Some(&path),
            on_tls,
        ));
    };

    if !crate::config::client_net_allowed(
        peer.ip(),
        &route.client_allowlist,
        &route.client_denylist,
    ) {
        return Ok(deny_response(
            &state,
            &cfg,
            peer,
            rid_ref,
            "client_net_deny",
            StatusCode::FORBIDDEN,
            "<h1>403 Forbidden</h1><p>Client not allowed for this route</p>",
            Some(&host),
            Some(&path),
            on_tls,
        ));
    }

    // Optional per-route token bucket (after match; global limit already applied).
    if route.rate_limit_per_ip.is_some() || route.rate_limit_burst.is_some() {
        let rate = route
            .rate_limit_per_ip
            .unwrap_or(cfg.limits.rate_limit_per_ip);
        let burst = route
            .rate_limit_burst
            .unwrap_or(cfg.limits.rate_limit_burst);
        let route_key = format!("{}\0{}", route.host, route.prefix);
        if state
            .limiter
            .check_route_rate(peer.ip(), &route_key, rate, burst)
            == RateOutcome::RateLimited
        {
            return Ok(deny_response(
                &state,
                &cfg,
                peer,
                rid_ref,
                "route_rate_limit",
                StatusCode::TOO_MANY_REQUESTS,
                "<h1>429 Too Many Requests</h1><p>Route rate limit</p>",
                Some(&host),
                Some(&path),
                on_tls,
            ));
        }
    }

    let rid_fwd = rid
        .as_deref()
        .map(|id| (cfg.logging.request_id_header.as_str(), id));

    let max_body = route
        .max_body_bytes
        .unwrap_or_else(|| state.limiter.max_body_bytes());
    let max_response_body = match route.max_response_body_bytes {
        None => max_body,
        Some(0) => usize::MAX,
        Some(n) => n,
    };
    let request_timeout = Duration::from_secs(
        route
            .request_timeout_secs
            .unwrap_or_else(|| state.limiter.request_timeout().as_secs()),
    );
    let response_timeout = Duration::from_secs(
        route
            .response_timeout_secs
            .unwrap_or(request_timeout.as_secs()),
    );
    let response_idle = Duration::from_secs(
        route
            .response_idle_timeout_secs
            .unwrap_or_else(|| state.limiter.idle_timeout().as_secs().max(1)),
    );
    let outer_timeout = request_timeout.max(response_timeout);

    let proxied = tokio::time::timeout(
        outer_timeout,
        proxy_request(
            req,
            peer,
            &route,
            &cfg.proxy_protocol,
            max_body,
            max_response_body,
            response_timeout,
            response_idle,
            rid_fwd,
            &state.dns_cache,
            &state.upstream_health,
        ),
    )
    .await;

    match proxied {
        Ok(Ok(resp)) => {
            let (mut parts, body) = resp.into_parts();
            if let Some(ref id) = rid {
                if let (Ok(name), Ok(value)) = (
                    http::HeaderName::from_bytes(cfg.logging.request_id_header.as_bytes()),
                    http::HeaderValue::from_str(id),
                ) {
                    parts.headers.insert(name, value);
                }
                info!(
                    request_id = %id,
                    %peer,
                    %host,
                    %path,
                    status = %parts.status,
                    "proxied"
                );
            }
            let mut resp = Response::from_parts(parts, body);
            apply_security_headers(&mut resp, &cfg.security_headers, on_tls);
            apply_fixed_response_headers(&mut resp, &route.response_headers);
            // Pass through without re-buffering so H3 (and others) can stream frames.
            Ok(resp)
        }
        Ok(Err(e)) => {
            if let Some(ref id) = rid {
                warn!(request_id = %id, error = %e, "upstream proxy error");
            } else {
                warn!(error = %e, "upstream proxy error");
            }
            let (status, reason, client_detail) = match &e {
                ProxyError::BodyTooLarge => (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "body_too_large",
                    "Request body exceeds configured limit",
                ),
                ProxyError::UpstreamNotAllowed(_) => (
                    StatusCode::BAD_GATEWAY,
                    "upstream_ip_pin",
                    "Upstream not allowed by allowlist",
                ),
                ProxyError::Timeout => (
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream_timeout",
                    "Upstream timed out",
                ),
                ProxyError::AllUpstreamsDown => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upstream_all_down",
                    "All upstreams are currently unavailable",
                ),
                _ => (StatusCode::BAD_GATEWAY, "upstream_error", "Upstream error"),
            };
            state.audit.emit_proxy_deny(
                reason,
                status.as_u16(),
                &peer.to_string(),
                rid_ref,
                Some(&host),
                Some(&path),
            );
            let title = match status {
                StatusCode::PAYLOAD_TOO_LARGE => "413 Payload Too Large",
                StatusCode::GATEWAY_TIMEOUT => "504 Gateway Timeout",
                StatusCode::SERVICE_UNAVAILABLE => "503 Service Unavailable",
                _ => "502 Bad Gateway",
            };
            let mut resp = finalize_client_response(
                html_response(status, &format!("<h1>{title}</h1><p>{client_detail}</p>")),
                &cfg,
                rid_ref,
                on_tls,
            );
            apply_fixed_response_headers(&mut resp, &route.response_headers);
            Ok(resp)
        }
        Err(_) => {
            warn!(%peer, %host, %path, "upstream request timeout");
            state.audit.emit_proxy_deny(
                "upstream_timeout",
                StatusCode::GATEWAY_TIMEOUT.as_u16(),
                &peer.to_string(),
                rid_ref,
                Some(&host),
                Some(&path),
            );
            let mut resp = finalize_client_response(
                html_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "<h1>504 Gateway Timeout</h1><p>Upstream timed out</p>",
                ),
                &cfg,
                rid_ref,
                on_tls,
            );
            apply_fixed_response_headers(&mut resp, &route.response_headers);
            Ok(resp)
        }
    }
}

/// Hostname without port (`example.com:8443` → `example.com`, `[::1]:8443` → `[::1]`).
pub(crate) fn hostname_only(hostport: &str) -> &str {
    let s = hostport.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &s[..end + 2];
        }
        return s;
    }
    // Bare IPv6 literal without brackets (more than one colon): do not truncate.
    if s.bytes().filter(|&b| b == b':').count() > 1 {
        return s;
    }
    s.split(':').next().unwrap_or(s)
}

/// Effective request host for routing: `Host` header, else HTTP/2 `:authority`.
pub(crate) fn request_hostname<B>(req: &Request<B>) -> String {
    if let Some(h) = req
        .headers()
        .get(hyper::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        return hostname_only(h).to_string();
    }
    req.uri()
        .authority()
        .map(|a| a.host().to_string())
        .unwrap_or_default()
}

fn path_has_traversal(path: &str) -> bool {
    if path.split('/').any(|s| s == "..") {
        return true;
    }
    let lc = path.to_ascii_lowercase();
    lc.contains("%2e%2e")
        || lc.contains(".%2e")
        || lc.contains("%2e.")
        || lc.contains("%2f")
        || lc.contains("%5c")
        || lc.contains("%00")
}

/// Accept loop for plain HTTP/1.1 (with inbound PROXY policy + idle timeout).
pub async fn serve_http(listener: TcpListener, state: ProxyState) -> std::io::Result<()> {
    info!(addr = %listener.local_addr()?, "HTTP listener ready");
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "HTTP accept error; backing off briefly");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let state = state.clone();
        let Some(_slot) = ConnectionGuard::acquire(state.limiter.clone()) else {
            warn!(%peer, "connection limit reached");
            continue;
        };
        tokio::spawn(async move {
            let _slot = _slot;
            let cfg = state.config.load();
            let idle = state.limiter.idle_timeout().max(Duration::from_secs(1));
            let accepted = match tokio::time::timeout(
                idle,
                accept_with_inbound_proxy_placement(
                    stream,
                    peer,
                    cfg.proxy_protocol.inbound_enabled,
                    &cfg.proxy_protocol.inbound_allowlist,
                    &cfg.proxy_protocol.inbound_placement,
                ),
            )
            .await
            {
                Ok(Ok(Ok(v))) => v,
                Ok(Ok(Err(reason))) => {
                    warn!(
                        %peer,
                        reason = reason.as_str(),
                        "rejected inbound PROXY (plaintext)"
                    );
                    state
                        .audit
                        .emit_proxy_reject(&peer.to_string(), reason.as_str(), "plaintext");
                    return;
                }
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, %peer, "inbound PROXY probe failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer, "inbound PROXY probe timed out");
                    return;
                }
            };
            let (mut stream, client) = accepted;
            let max_hdr = state.limiter.max_header_bytes();
            let cfg_early = state.config.load_full();
            // Pre-hyper raw scan: hyper may drop CL or TE before our handler sees both.
            let header_block = match tokio::time::timeout(
                idle,
                read_http_header_block(&mut stream, max_hdr),
            )
            .await
            {
                Ok(Ok(b)) => b,
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, %peer, "header read failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer, "header read timed out");
                    return;
                }
            };
            // Clean 0-byte EOF (e.g. TCP health probe): close quietly without banning.
            if header_block.is_empty() {
                return;
            }
            if !http_headers_complete(&header_block) {
                write_early_http_deny(
                    &mut stream,
                    &state,
                    &cfg_early,
                    client,
                    &header_block,
                    StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                    "header_bomb",
                    "Request Header Fields Too Large",
                )
                .await;
                return;
            }
            if raw_http_headers_smuggling(&header_block) {
                write_early_http_deny(
                    &mut stream,
                    &state,
                    &cfg_early,
                    client,
                    &header_block,
                    StatusCode::BAD_REQUEST,
                    "smuggling",
                    "Transfer-Encoding and Content-Length conflict",
                )
                .await;
                return;
            }
            let (inner, unread) = stream.into_parts();
            let mut replay = header_block;
            replay.extend_from_slice(&unread);
            let stream = PrefixedStream::new(inner, replay);
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| {
                let state = state.clone();
                async move { handle_request_with_tls(req, client, state, false, None).await }
            });
            let res = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(idle)
                .serve_connection(io, svc)
                .await;
            if let Err(e) = res {
                tracing::debug!(error = %e, %peer, "connection closed");
            }
        });
    }
}

#[cfg(test)]
mod smuggling_tests {
    use super::{path_has_traversal, raw_http_headers_smuggling};

    #[test]
    fn detects_cl_te() {
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(raw_http_headers_smuggling(raw));
    }

    #[test]
    fn detects_conflicting_duplicate_cl() {
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nContent-Length: 9\r\n\r\n";
        assert!(raw_http_headers_smuggling(raw));
    }

    #[test]
    fn detects_obfuscated_space_before_colon() {
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length : 4\r\n\r\n";
        assert!(raw_http_headers_smuggling(raw));
    }

    #[test]
    fn allows_cl_only() {
        let raw = b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\n";
        assert!(!raw_http_headers_smuggling(raw));
    }

    #[test]
    fn detects_encoded_path_traversal() {
        assert!(path_has_traversal("/a/../b"));
        assert!(path_has_traversal("/%2e%2e/etc/passwd"));
        assert!(path_has_traversal("/%2E./secret"));
        assert!(path_has_traversal("/a%2fb"));
        assert!(path_has_traversal("/a%5cb"));
        assert!(path_has_traversal("/a%00b"));
        assert!(!path_has_traversal("/api/v1/items.json"));
    }
}

#[cfg(test)]
mod host_tests {
    use super::{hostname_only, request_hostname};
    use hyper::Request;

    #[test]
    fn hostname_only_strips_port() {
        assert_eq!(hostname_only("sedat-lab.ppc.at:8443"), "sedat-lab.ppc.at");
        assert_eq!(hostname_only("sedat-lab.ppc.at"), "sedat-lab.ppc.at");
        assert_eq!(hostname_only("[::1]:8443"), "[::1]");
        assert_eq!(hostname_only("[::1]"), "[::1]");
        assert_eq!(hostname_only("::1"), "::1");
    }

    #[test]
    fn request_hostname_from_host_header() {
        let req = Request::builder()
            .uri("/hello/")
            .header("host", "sedat-lab.ppc.at:8443")
            .body(())
            .unwrap();
        assert_eq!(request_hostname(&req), "sedat-lab.ppc.at");
    }

    #[test]
    fn request_hostname_from_http2_authority() {
        let req = Request::builder()
            .uri("https://sedat-lab.ppc.at:8443/hello/")
            .body(())
            .unwrap();
        assert!(req.headers().get("host").is_none());
        assert_eq!(request_hostname(&req), "sedat-lab.ppc.at");
    }
}
