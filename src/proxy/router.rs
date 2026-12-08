//! Virtual-host / path-prefix routing.

use crate::config::{PathRoute, RoutesConfig};

/// Resolved upstream route.
#[derive(Debug, Clone)]
pub struct RouteMatch {
    /// Matched host.
    pub host: String,
    /// Matched path prefix.
    pub prefix: String,
    /// Upstream base URL.
    pub upstream: String,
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
        if path.starts_with(&p.prefix) {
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
        upstream: p.upstream.clone(),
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
    fn unknown_host() {
        let routes = RoutesConfig { hosts: vec![] };
        assert!(resolve_route(&routes, "nope", "/").is_none());
    }
}
