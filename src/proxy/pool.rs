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
//! Upstream pools (S-03), health checks (S-04), and idempotent retries (S-05).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use dashmap::DashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};

use crate::config::SedatConfig;

use super::forward::connect_pinned_upstream;
use super::router::RouteMatch;
use super::upstream_pin::DnsCache;

/// Default methods eligible for automatic retry when `retry_methods` is empty.
pub const DEFAULT_RETRY_METHODS: &[&str] = &["GET", "HEAD"];

/// Half-open cooldown (ms) before retrying a passively-down backend when active probes are off.
const PASSIVE_RECOVERY_COOLDOWN_MS: u64 = 30_000;

/// Live health + RR counters for upstream pool members.
#[derive(Debug, Default)]
pub struct UpstreamHealth {
    /// `upstream URL` → member state.
    members: DashMap<String, MemberState>,
    /// `host\0prefix` → round-robin cursor.
    rr: DashMap<String, AtomicUsize>,
}

#[derive(Debug)]
struct MemberState {
    up: AtomicBool,
    /// Last probe unix-ish stamp for admin display (ms since start via Instant).
    last_ok: AtomicU64,
    last_fail: AtomicU64,
    /// Process-relative monotonic millis of last status change (best-effort).
    changed_ms: AtomicU64,
    /// Consecutive transport failures (passive).
    fail_streak: AtomicUsize,
    /// Consecutive successes while down (passive recover).
    ok_streak: AtomicUsize,
}

impl MemberState {
    fn new_up() -> Self {
        Self {
            up: AtomicBool::new(true),
            last_ok: AtomicU64::new(0),
            last_fail: AtomicU64::new(0),
            changed_ms: AtomicU64::new(0),
            fail_streak: AtomicUsize::new(0),
            ok_streak: AtomicUsize::new(0),
        }
    }
}

impl UpstreamHealth {
    /// Create empty registry (members default up until first failed probe).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `upstream` is considered healthy. Unknown → up (fail-open until probed).
    #[must_use]
    pub fn is_up(&self, upstream: &str) -> bool {
        self.members
            .get(upstream)
            .map(|m| m.up.load(Ordering::Relaxed))
            .unwrap_or(true)
    }

    /// Whether a down member's passive cooldown has elapsed (half-open probe candidate).
    fn passive_cooldown_elapsed(&self, upstream: &str) -> bool {
        let Some(m) = self.members.get(upstream) else {
            return false;
        };
        if m.up.load(Ordering::Relaxed) {
            return true;
        }
        let last_fail = m.last_fail.load(Ordering::Relaxed);
        if last_fail == 0 {
            return false;
        }
        instant_ms().saturating_sub(last_fail) >= PASSIVE_RECOVERY_COOLDOWN_MS
    }

    /// Snapshot for metrics / admin (`upstream`, `up` as 0/1).
    #[must_use]
    pub fn snapshot(&self) -> Vec<(String, bool)> {
        let mut out: Vec<_> = self
            .members
            .iter()
            .map(|e| (e.key().clone(), e.up.load(Ordering::Relaxed)))
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Force member health (tests / admin tooling).
    pub fn set_up(&self, upstream: &str, up: bool) {
        self.mark(upstream, up);
    }

    /// Passive observation from a real forward attempt.
    ///
    /// `fail_threshold` consecutive failures → down; `recover_threshold`
    /// consecutive successes while down → up. Active probes still call [`Self::set_up`].
    pub fn observe(&self, upstream: &str, ok: bool, fail_threshold: u32, recover_threshold: u32) {
        let fail_need = fail_threshold.max(1) as usize;
        let recover_need = recover_threshold.max(1) as usize;
        let entry = self
            .members
            .entry(upstream.to_string())
            .or_insert_with(MemberState::new_up);
        let now = instant_ms();
        if ok {
            entry.last_ok.store(now, Ordering::Relaxed);
            entry.fail_streak.store(0, Ordering::Relaxed);
            let was_up = entry.up.load(Ordering::Relaxed);
            if was_up {
                entry.ok_streak.store(0, Ordering::Relaxed);
                return;
            }
            let streak = entry.ok_streak.fetch_add(1, Ordering::Relaxed) + 1;
            if streak >= recover_need {
                entry.ok_streak.store(0, Ordering::Relaxed);
                drop(entry);
                self.mark(upstream, true);
            }
        } else {
            entry.last_fail.store(now, Ordering::Relaxed);
            entry.ok_streak.store(0, Ordering::Relaxed);
            let streak = entry.fail_streak.fetch_add(1, Ordering::Relaxed) + 1;
            if streak >= fail_need && entry.up.load(Ordering::Relaxed) {
                drop(entry);
                self.mark(upstream, false);
            }
        }
    }

    fn ensure_member(&self, upstream: &str) {
        self.members
            .entry(upstream.to_string())
            .or_insert_with(MemberState::new_up);
    }

    fn mark(&self, upstream: &str, ok: bool) {
        let entry = self
            .members
            .entry(upstream.to_string())
            .or_insert_with(MemberState::new_up);
        let was = entry.up.load(Ordering::Relaxed);
        entry.up.store(ok, Ordering::Relaxed);
        let now = instant_ms();
        if ok {
            entry.last_ok.store(now, Ordering::Relaxed);
            entry.fail_streak.store(0, Ordering::Relaxed);
            entry.ok_streak.store(0, Ordering::Relaxed);
        } else {
            entry.last_fail.store(now, Ordering::Relaxed);
            entry.ok_streak.store(0, Ordering::Relaxed);
        }
        if was != ok {
            entry.changed_ms.store(now, Ordering::Relaxed);
            if ok {
                debug!(upstream, "upstream health: up");
            } else {
                warn!(upstream, "upstream health: down");
            }
        }
    }

    fn next_rr(&self, route_key: &str, len: usize) -> usize {
        if len == 0 {
            return 0;
        }
        let entry = self
            .rr
            .entry(route_key.to_string())
            .or_insert_with(|| AtomicUsize::new(0));
        entry.fetch_add(1, Ordering::Relaxed) % len
    }
}

fn instant_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(Instant::now);
    // Offset by 1 so `0` unambiguously means "never recorded".
    (start.elapsed().as_millis() as u64).saturating_add(1)
}

/// Effective pool member URLs for a route (`upstreams` or single `upstream`).
#[must_use]
pub fn pool_members(route: &RouteMatch) -> Vec<String> {
    if route.upstreams.is_empty() {
        vec![route.upstream.clone()]
    } else {
        route.upstreams.clone()
    }
}

/// Route key for RR counters.
#[must_use]
pub fn route_key(route: &RouteMatch) -> String {
    format!("{}\0{}", route.host, route.prefix)
}

/// Whether this route gates selection on health (active probe and/or passive).
#[must_use]
pub fn health_gating(route: &RouteMatch) -> bool {
    route.upstream_health_interval_secs > 0 || route.upstream_health_passive
}

/// Ordered attempt list: healthy members first (policy order); empty if all down
/// and health gating is enabled for the route.
#[allow(clippy::result_unit_err)]
pub fn ordered_attempts(route: &RouteMatch, health: &UpstreamHealth) -> Result<Vec<String>, ()> {
    let members = pool_members(route);
    if members.is_empty() {
        return Err(());
    }
    let health_on = health_gating(route);
    let passive_only = route.upstream_health_passive && route.upstream_health_interval_secs == 0;
    let healthy: Vec<String> = members
        .iter()
        .filter(|m| health.is_up(m) || (passive_only && health.passive_cooldown_elapsed(m)))
        .cloned()
        .collect();
    if health_on && healthy.is_empty() {
        return Err(());
    }
    let pool = if healthy.is_empty() { members } else { healthy };
    Ok(order_by_policy(
        &pool,
        &route.upstream_policy,
        health,
        &route_key(route),
    ))
}

fn order_by_policy(
    pool: &[String],
    policy: &str,
    health: &UpstreamHealth,
    key: &str,
) -> Vec<String> {
    if pool.is_empty() {
        return Vec::new();
    }
    match policy {
        "random" => {
            let i = fastrand_index(pool.len());
            rotate(pool, i)
        }
        "rr" | "round_robin" | "round-robin" => {
            let i = health.next_rr(key, pool.len());
            rotate(pool, i)
        }
        _ => pool.to_vec(), // "first" and unknown → stable order
    }
}

fn rotate(pool: &[String], start: usize) -> Vec<String> {
    let n = pool.len();
    let start = start % n;
    (0..n).map(|i| pool[(start + i) % n].clone()).collect()
}

fn fastrand_index(len: usize) -> usize {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_ok() {
        (u64::from_ne_bytes(bytes) as usize) % len.max(1)
    } else {
        (instant_ms() as usize) % len.max(1)
    }
}

/// Whether this HTTP method may be retried for the route.
#[must_use]
pub fn method_retryable(method: &http::Method, allow: &[String]) -> bool {
    let name = method.as_str();
    if allow.is_empty() {
        return DEFAULT_RETRY_METHODS
            .iter()
            .any(|m| m.eq_ignore_ascii_case(name));
    }
    allow.iter().any(|m| m.eq_ignore_ascii_case(name))
}

/// Max connect/forward attempts = `retry_max + 1`, at least 1.
#[must_use]
pub fn max_attempts(retry_max: u32) -> usize {
    (retry_max as usize).saturating_add(1).max(1)
}

/// Background health probes for all configured pool members.
pub async fn run_health_loop(
    config: Arc<arc_swap::ArcSwap<SedatConfig>>,
    health: Arc<UpstreamHealth>,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last: HashMap<String, Instant> = HashMap::new();
    let dns_cache = DnsCache::new();
    loop {
        tick.tick().await;
        let cfg = config.load_full();
        let now = Instant::now();
        for host in &cfg.routes.hosts {
            for path in &host.paths {
                let interval = path.upstream_health_interval_secs;
                if interval == 0 {
                    continue;
                }
                let members = if path.upstreams.is_empty() {
                    vec![path.upstream.clone()]
                } else {
                    path.upstreams.clone()
                };
                for m in members {
                    if m.trim().is_empty() {
                        continue;
                    }
                    health.ensure_member(&m);
                    let due = last
                        .get(&m)
                        .map(|t| now.duration_since(*t) >= Duration::from_secs(interval))
                        .unwrap_or(true);
                    if !due {
                        continue;
                    }
                    last.insert(m.clone(), now);
                    let method = path.upstream_health_method.clone();
                    let hpath = path.upstream_health_path.clone();
                    let timeout = Duration::from_secs(path.upstream_health_timeout_secs.max(1));
                    let allowlist = path.upstream_allowlist.clone();
                    let refresh = Duration::from_secs(path.upstream_dns_refresh_secs);
                    let health = health.clone();
                    let dns_cache = dns_cache.clone();
                    tokio::spawn(async move {
                        let ok = probe_upstream(
                            &m, &method, &hpath, timeout, &allowlist, &dns_cache, refresh,
                        )
                        .await;
                        health.mark(&m, ok);
                    });
                }
            }
        }
    }
}

async fn probe_upstream(
    url: &str,
    method: &str,
    path: &str,
    timeout: Duration,
    allowlist: &[String],
    dns_cache: &DnsCache,
    refresh: Duration,
) -> bool {
    let Ok(uri) = url.parse::<http::Uri>() else {
        return false;
    };
    let scheme = uri.scheme_str().unwrap_or("http");
    let Some(auth) = uri.authority() else {
        return false;
    };
    let host = auth.host().to_string();
    let use_tls = scheme.eq_ignore_ascii_case("https");
    let port = auth.port_u16().unwrap_or(if use_tls { 443 } else { 80 });
    let m = method.trim().to_ascii_lowercase();

    let fut = async {
        let stream = connect_pinned_upstream(&host, port, allowlist, dns_cache, refresh)
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if m == "tcp" || m.is_empty() || use_tls {
            // HTTPS health checks default to TCP connect check to avoid duplicating TLS config;
            // pinned allowlist is already enforced above.
            return Ok(true);
        }
        probe_http_on_stream(stream, &host, &m, path).await
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(v)) => v,
        _ => false,
    }
}

async fn probe_http_on_stream(
    mut stream: tokio::net::TcpStream,
    host: &str,
    method: &str,
    path: &str,
) -> std::io::Result<bool> {
    let path = if path.is_empty() { "/" } else { path };
    let verb = if method == "get" { "GET" } else { "HEAD" };
    let req = format!("{verb} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(false);
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let Some(first_line) = text.lines().next() else {
        return Ok(false);
    };
    let mut parts = first_line.split_whitespace();
    let Some(proto) = parts.next() else {
        return Ok(false);
    };
    if !proto.starts_with("HTTP/") {
        return Ok(false);
    }
    let Some(code_str) = parts.next() else {
        return Ok(false);
    };
    let Ok(code) = code_str.parse::<u16>() else {
        return Ok(false);
    };
    // 2xx/3xx = healthy; 4xx/5xx = unhealthy.
    Ok((200..400).contains(&code))
}

/// Collect unique upstream URLs from live config (for admin listing).
#[must_use]
pub fn configured_upstreams(cfg: &SedatConfig) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    for h in &cfg.routes.hosts {
        for p in &h.paths {
            if p.upstreams.is_empty() {
                if !p.upstream.trim().is_empty() {
                    set.insert(p.upstream.clone());
                }
            } else {
                for u in &p.upstreams {
                    if !u.trim().is_empty() {
                        set.insert(u.clone());
                    }
                }
            }
        }
    }
    set.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FixedResponseHeader;

    fn route(upstreams: Vec<&str>, policy: &str) -> RouteMatch {
        RouteMatch {
            host: "ex".into(),
            prefix: "/".into(),
            strip_prefix: true,
            proxy_protocol_outbound: String::new(),
            upstream: upstreams
                .first()
                .copied()
                .unwrap_or("http://127.0.0.1:1")
                .into(),
            upstreams: upstreams.into_iter().map(str::to_string).collect(),
            upstream_policy: policy.into(),
            upstream_allowlist: vec![],
            upstream_dns_refresh_secs: 60,
            upstream_mtls_cert: String::new(),
            upstream_mtls_key: String::new(),
            upstream_mtls_ca: String::new(),
            response_headers: Vec::<FixedResponseHeader>::new(),
            max_body_bytes: None,
            request_timeout_secs: None,
            response_timeout_secs: None,
            max_response_body_bytes: None,
            response_idle_timeout_secs: None,
            client_allowlist: vec![],
            client_denylist: vec![],
            upstream_health_interval_secs: 0,
            upstream_health_method: "tcp".into(),
            upstream_health_path: "/".into(),
            upstream_health_timeout_secs: 2,
            retry_max: 0,
            retry_backoff_ms: 0,
            retry_methods: vec![],
            rate_limit_per_ip: None,
            rate_limit_burst: None,
            upstream_health_passive: false,
            upstream_health_fail_threshold: 3,
            upstream_health_recover_threshold: 1,
        }
    }

    #[test]
    fn first_policy_keeps_order() {
        let h = UpstreamHealth::new();
        let r = route(vec!["http://a", "http://b"], "first");
        let a = ordered_attempts(&r, &h).unwrap();
        assert_eq!(a, vec!["http://a".to_string(), "http://b".to_string()]);
    }

    #[test]
    fn all_down_with_health_enabled_errors() {
        let h = UpstreamHealth::new();
        h.mark("http://a", false);
        h.mark("http://b", false);
        let mut r = route(vec!["http://a", "http://b"], "first");
        r.upstream_health_interval_secs = 5;
        assert!(ordered_attempts(&r, &h).is_err());
    }

    #[test]
    fn skips_unhealthy_member() {
        let h = UpstreamHealth::new();
        h.mark("http://a", false);
        h.mark("http://b", true);
        let mut r = route(vec!["http://a", "http://b"], "first");
        r.upstream_health_interval_secs = 5;
        let a = ordered_attempts(&r, &h).unwrap();
        assert_eq!(a, vec!["http://b".to_string()]);
    }

    #[test]
    fn passive_observe_marks_down_and_recovers() {
        let h = UpstreamHealth::new();
        h.observe("http://a", false, 3, 1);
        h.observe("http://a", false, 3, 1);
        assert!(h.is_up("http://a"));
        h.observe("http://a", false, 3, 1);
        assert!(!h.is_up("http://a"));
        h.observe("http://a", true, 3, 1);
        assert!(h.is_up("http://a"));
    }

    #[test]
    fn passive_gating_without_active_interval() {
        let h = UpstreamHealth::new();
        h.mark("http://a", false);
        let mut r = route(vec!["http://a"], "first");
        r.upstream_health_passive = true;
        assert!(ordered_attempts(&r, &h).is_err());
    }

    #[test]
    fn retry_methods_default_get_head() {
        assert!(method_retryable(&http::Method::GET, &[]));
        assert!(method_retryable(&http::Method::HEAD, &[]));
        assert!(!method_retryable(&http::Method::POST, &[]));
        assert!(method_retryable(&http::Method::POST, &["POST".into()]));
    }
}
