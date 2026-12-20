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
//! Virtual-host / path-prefix routing.

use crate::config::{PathRoute, RoutesConfig};

/// Resolved upstream route.
#[derive(Debug, Clone)]
pub struct RouteMatch {
    /// Matched host.
    pub host: String,
    /// Matched path prefix.
    pub prefix: String,
    /// Remove the matched prefix before forwarding. Default true.
    pub strip_prefix: bool,
    /// Per-path PROXY override. Empty inherits the global outbound mode.
    pub proxy_protocol_outbound: String,
    /// Primary upstream base URL (compat / single member).
    pub upstream: String,
    /// Optional pool (empty → `[upstream]`).
    pub upstreams: Vec<String>,
    /// `first` | `rr` | `random`.
    pub upstream_policy: String,
    /// Upstream IP/CIDR/hostname pin (empty = unrestricted).
    pub upstream_allowlist: Vec<String>,
    /// DNS re-resolve interval for upstream host + hostname pins (secs; 0 = every connect).
    pub upstream_dns_refresh_secs: u64,
    /// Optional client cert PEM for upstream mTLS (empty = off).
    pub upstream_mtls_cert: String,
    /// Optional client key PEM for upstream mTLS.
    pub upstream_mtls_key: String,
    /// Optional CA PEM to verify upstream TLS (empty = webpki roots).
    pub upstream_mtls_ca: String,
    /// Fixed response headers for this route (after global security headers).
    pub response_headers: Vec<crate::config::FixedResponseHeader>,
    /// Optional body cap override (`None` = global `[limits].max_body_bytes`).
    pub max_body_bytes: Option<usize>,
    /// Optional overall proxy timeout override (`None` = global request timeout).
    pub request_timeout_secs: Option<u64>,
    /// Optional upstream response timeout (`None` = effective request timeout).
    pub response_timeout_secs: Option<u64>,
    /// Optional response body cap (`None` = request max; `Some(0)` = unlimited).
    pub max_response_body_bytes: Option<usize>,
    /// Optional idle between response reads (`None` = global idle_timeout).
    pub response_idle_timeout_secs: Option<u64>,
    /// Client IP/CIDR allowlist (empty = unrestricted).
    pub client_allowlist: Vec<String>,
    /// Client IP/CIDR denylist (checked before allowlist).
    pub client_denylist: Vec<String>,
    /// Health interval secs (`0` = off).
    pub upstream_health_interval_secs: u64,
    /// `tcp` | `head` | `get`.
    pub upstream_health_method: String,
    /// Path for HTTP health probes.
    pub upstream_health_path: String,
    /// Health probe timeout secs.
    pub upstream_health_timeout_secs: u64,
    /// Extra retries after first attempt.
    pub retry_max: u32,
    /// Backoff between retries (ms).
    pub retry_backoff_ms: u64,
    /// Methods allowed to retry (empty = GET, HEAD).
    pub retry_methods: Vec<String>,
    /// Optional per-route rate (req/s); `None` = no route bucket.
    pub rate_limit_per_ip: Option<u32>,
    /// Optional per-route burst.
    pub rate_limit_burst: Option<u32>,
    /// Passive health from real forwards.
    pub upstream_health_passive: bool,
    /// Failures before marking down.
    pub upstream_health_fail_threshold: u32,
    /// Successes before marking up.
    pub upstream_health_recover_threshold: u32,
}

fn prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if !path.starts_with(prefix) {
        return false;
    }
    prefix.ends_with('/')
        || path.len() == prefix.len()
        || path.as_bytes().get(prefix.len()) == Some(&b'/')
}

/// Resolve host + path to a route. Longest matching prefix wins. Unknown host → `None`.
pub fn resolve_route(routes: &RoutesConfig, host: &str, path: &str) -> Option<RouteMatch> {
    let host_lc = host.to_ascii_lowercase();
    let vhost = routes
        .hosts
        .iter()
        .find(|h| h.host.eq_ignore_ascii_case(&host_lc))?;

    let mut best: Option<&PathRoute> = None;
    for p in &vhost.paths {
        if prefix_matches(&p.prefix, path) {
            match best {
                None => best = Some(p),
                Some(cur) if p.prefix.len() > cur.prefix.len() => best = Some(p),
                _ => {}
            }
        }
    }
    best.map(|p| RouteMatch {
        host: vhost.host.clone(),
        prefix: p.prefix.clone(),
        strip_prefix: p.strip_prefix,
        proxy_protocol_outbound: p.proxy_protocol_outbound.clone(),
        upstream: p.upstream.clone(),
        upstreams: p.upstreams.clone(),
        upstream_policy: p.upstream_policy.clone(),
        upstream_allowlist: p.upstream_allowlist.clone(),
        upstream_dns_refresh_secs: p.upstream_dns_refresh_secs,
        upstream_mtls_cert: p.upstream_mtls_cert.clone(),
        upstream_mtls_key: p.upstream_mtls_key.clone(),
        upstream_mtls_ca: p.upstream_mtls_ca.clone(),
        response_headers: p.response_headers.clone(),
        max_body_bytes: p.max_body_bytes,
        request_timeout_secs: p.request_timeout_secs,
        response_timeout_secs: p.response_timeout_secs,
        max_response_body_bytes: p.max_response_body_bytes,
        response_idle_timeout_secs: p.response_idle_timeout_secs,
        client_allowlist: p.client_allowlist.clone(),
        client_denylist: p.client_denylist.clone(),
        upstream_health_interval_secs: p.upstream_health_interval_secs,
        upstream_health_method: p.upstream_health_method.clone(),
        upstream_health_path: p.upstream_health_path.clone(),
        upstream_health_timeout_secs: p.upstream_health_timeout_secs,
        retry_max: p.retry_max,
        retry_backoff_ms: p.retry_backoff_ms,
        retry_methods: p.retry_methods.clone(),
        rate_limit_per_ip: p.rate_limit_per_ip,
        rate_limit_burst: p.rate_limit_burst,
        upstream_health_passive: p.upstream_health_passive,
        upstream_health_fail_threshold: p.upstream_health_fail_threshold,
        upstream_health_recover_threshold: p.upstream_health_recover_threshold,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{HostRoute, PathRoute, RoutesConfig};

    #[test]
    fn longest_prefix() {
        let routes = RoutesConfig {
            hosts: vec![HostRoute {
                host: "example.com".into(),
                paths: vec![
                    PathRoute {
                        prefix: "/".into(),
                        upstream: "http://127.0.0.1:1".into(),
                        ..Default::default()
                    },
                    PathRoute {
                        prefix: "/api".into(),
                        upstream: "http://127.0.0.1:2".into(),
                        ..Default::default()
                    },
                ],
            }],
        };
        let m = resolve_route(&routes, "example.com", "/api/v1").unwrap();
        assert_eq!(m.upstream, "http://127.0.0.1:2");
        let exact = resolve_route(&routes, "example.com", "/api").unwrap();
        assert_eq!(exact.upstream, "http://127.0.0.1:2");
        // Prefix boundary: /api must NOT hijack /apiv2.
        let sibling = resolve_route(&routes, "example.com", "/apiv2").unwrap();
        assert_eq!(sibling.upstream, "http://127.0.0.1:1");
    }

    #[test]
    fn carries_route_limit_overrides() {
        let routes = RoutesConfig {
            hosts: vec![HostRoute {
                host: "example.com".into(),
                paths: vec![PathRoute {
                    prefix: "/big".into(),
                    upstream: "http://127.0.0.1:9".into(),
                    max_body_bytes: Some(9_000_000),
                    request_timeout_secs: Some(90),
                    response_timeout_secs: Some(300),
                    ..Default::default()
                }],
            }],
        };
        let m = resolve_route(&routes, "example.com", "/big/file").unwrap();
        assert_eq!(m.max_body_bytes, Some(9_000_000));
        assert_eq!(m.request_timeout_secs, Some(90));
        assert_eq!(m.response_timeout_secs, Some(300));
    }

    #[test]
    fn carries_client_net_filters() {
        let routes = RoutesConfig {
            hosts: vec![HostRoute {
                host: "example.com".into(),
                paths: vec![PathRoute {
                    prefix: "/admin".into(),
                    upstream: "http://127.0.0.1:9".into(),
                    client_allowlist: vec!["10.0.0.0/8".into()],
                    client_denylist: vec!["10.0.0.1".into()],
                    ..Default::default()
                }],
            }],
        };
        let m = resolve_route(&routes, "example.com", "/admin").unwrap();
        assert_eq!(m.client_allowlist, vec!["10.0.0.0/8".to_string()]);
        assert_eq!(m.client_denylist, vec!["10.0.0.1".to_string()]);
    }

    #[test]
    fn carries_pool_and_retry() {
        let routes = RoutesConfig {
            hosts: vec![HostRoute {
                host: "example.com".into(),
                paths: vec![PathRoute {
                    prefix: "/".into(),
                    upstream: "http://127.0.0.1:1".into(),
                    upstreams: vec!["http://127.0.0.1:1".into(), "http://127.0.0.1:2".into()],
                    upstream_policy: "rr".into(),
                    retry_max: 2,
                    ..Default::default()
                }],
            }],
        };
        let m = resolve_route(&routes, "example.com", "/").unwrap();
        assert_eq!(m.upstreams.len(), 2);
        assert_eq!(m.upstream_policy, "rr");
        assert_eq!(m.retry_max, 2);
    }

    #[test]
    fn unknown_host() {
        let routes = RoutesConfig { hosts: vec![] };
        assert!(resolve_route(&routes, "nope", "/").is_none());
    }
}
