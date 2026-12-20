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
//! Regex and semantic validation for client-visible config fields.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::sync::OnceLock;

use regex::Regex;

use super::schema::SedatConfig;

/// Validation failure with best-effort line number.
#[derive(Debug, Clone)]
pub struct ValidationError {
    /// 1-based line hint.
    pub line: usize,
    /// Reason.
    pub message: String,
}

fn host_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?$|^localhost$|^(\d{1,3}\.){3}\d{1,3}$|^\[?[0-9a-f:]+\]?$").expect("host regex")
    })
}

fn path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^/[\x20-\x7E]*$").expect("path regex"))
}

fn upstream_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^https?://[A-Za-z0-9.\-:\[\]]+(:\d{1,5})?(/[\x20-\x7E]*)?$")
            .expect("upstream regex")
    })
}

fn listen_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(\d{1,3}\.){3}\d{1,3}:\d{1,5}$|^\[?[0-9a-fA-F:]+\]?:\d{1,5}$|^[A-Za-z0-9.\-]+:\d{1,5}$")
            .expect("listen regex")
    })
}

fn email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[^@\s]+@[^@\s]+\.[^@\s]+$").expect("email regex"))
}

fn valid_acme_domain(d: &str) -> bool {
    if let Some(bare) = d.strip_prefix("*.") {
        bare.contains('.') && host_re().is_match(bare)
    } else {
        host_re().is_match(d)
    }
}

fn valid_loopback_socket_addr(addr: &str) -> bool {
    if let Ok(sa) = SocketAddr::from_str(addr) {
        return sa.ip().is_loopback();
    }
    if let Some((host, port)) = addr.rsplit_once(':') {
        if host.eq_ignore_ascii_case("localhost") && port.parse::<u16>().is_ok() {
            return true;
        }
    }
    false
}

fn find_line(text: &str, needle: &str) -> usize {
    text.lines()
        .enumerate()
        .find(|(_, l)| l.contains(needle))
        .map(|(i, _)| i + 1)
        .unwrap_or(1)
}

fn err(line: usize, message: impl Into<String>) -> ValidationError {
    ValidationError {
        line,
        message: message.into(),
    }
}

/// Hop-by-hop / framing headers must not be set as fixed route response headers.
fn is_forbidden_fixed_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
            | "content-length"
            | "host"
    )
}

/// Validate a parsed config against regex/semantic rules.
pub fn validate_config(cfg: &SedatConfig, source: &str) -> Result<(), ValidationError> {
    for field in [
        &cfg.server.listen,
        &cfg.server.listen_tls,
        &cfg.server.http_redirect_listen,
    ] {
        if !listen_re().is_match(field) {
            return Err(err(
                find_line(source, field),
                format!("invalid listen address `{field}`"),
            ));
        }
    }

    if !cfg.embedded_docs.sedat_path.starts_with('/')
        || !path_re().is_match(&cfg.embedded_docs.sedat_path)
    {
        return Err(err(
            find_line(source, &cfg.embedded_docs.sedat_path),
            "embedded_docs.sedat_path must be an absolute path",
        ));
    }
    if !cfg.embedded_docs.seda_path.starts_with('/')
        || !path_re().is_match(&cfg.embedded_docs.seda_path)
    {
        return Err(err(
            find_line(source, &cfg.embedded_docs.seda_path),
            "embedded_docs.seda_path must be an absolute path",
        ));
    }

    match cfg.proxy_protocol.outbound.as_str() {
        "off" | "v1" | "v2" => {}
        other => {
            return Err(err(
                find_line(source, other),
                format!("proxy_protocol.outbound must be off|v1|v2, got `{other}`"),
            ));
        }
    }

    match cfg.proxy_protocol.inbound_placement.as_str() {
        "before_tls" | "after_tls" => {}
        other => {
            return Err(err(
                find_line(source, other),
                format!(
                    "proxy_protocol.inbound_placement must be before_tls|after_tls, got `{other}`"
                ),
            ));
        }
    }

    for cidr in &cfg.proxy_protocol.inbound_allowlist {
        if parse_cidr(cidr).is_err() {
            return Err(err(
                find_line(source, cidr),
                format!("invalid CIDR `{cidr}`"),
            ));
        }
    }
    if cfg.proxy_protocol.inbound_enabled && cfg.proxy_protocol.inbound_allowlist.is_empty() {
        return Err(err(
            find_line(source, "inbound_enabled"),
            "inbound PROXY enabled but inbound_allowlist is empty (fail-closed)",
        ));
    }

    for mode in [&cfg.hardening.landlock, &cfg.hardening.seccomp] {
        match mode.as_str() {
            "auto" | "off" | "required" => {}
            other => {
                return Err(err(
                    find_line(source, other),
                    format!("hardening mode must be auto|off|required, got `{other}`"),
                ));
            }
        }
    }

    if !crate::proxy::valid_header_name(&cfg.logging.request_id_header) {
        return Err(err(
            find_line(source, &cfg.logging.request_id_header),
            format!(
                "logging.request_id_header must be a valid HTTP token, got `{}`",
                cfg.logging.request_id_header
            ),
        ));
    }

    for (key, value) in [
        (
            "security_headers.content_security_policy",
            cfg.security_headers.content_security_policy.as_str(),
        ),
        (
            "security_headers.strict_transport_security",
            cfg.security_headers.strict_transport_security.as_str(),
        ),
        (
            "security_headers.permissions_policy",
            cfg.security_headers.permissions_policy.as_str(),
        ),
        (
            "security_headers.referrer_policy",
            cfg.security_headers.referrer_policy.as_str(),
        ),
    ] {
        if value.is_empty() {
            continue;
        }
        if !crate::proxy::is_safe_header_value(value) {
            return Err(err(
                find_line(source, value),
                format!("{key} must be printable ASCII without CR/LF"),
            ));
        }
        if value.len() > 8_192 {
            return Err(err(
                find_line(source, key),
                format!("{key} exceeds 8192 bytes"),
            ));
        }
    }

    if !crate::audit::valid_audit_path(&cfg.logging.audit_jsonl) {
        return Err(err(
            find_line(source, &cfg.logging.audit_jsonl),
            format!(
                "logging.audit_jsonl must be empty or a local file path, got `{}`",
                cfg.logging.audit_jsonl
            ),
        ));
    }

    if !crate::audit::valid_audit_path(&cfg.server.admin_token_file) {
        return Err(err(
            find_line(source, &cfg.server.admin_token_file),
            format!(
                "server.admin_token_file must be empty or a local file path, got `{}`",
                cfg.server.admin_token_file
            ),
        ));
    }
    if cfg.server.admin_token.len() > 512 {
        return Err(err(
            find_line(source, "admin_token"),
            "server.admin_token must be at most 512 bytes",
        ));
    }

    if let Some(ref addr) = cfg.server.metrics_listen {
        if !addr.is_empty() {
            if !listen_re().is_match(addr) {
                return Err(err(
                    find_line(source, addr),
                    format!("invalid metrics_listen address `{addr}`"),
                ));
            }
            if !valid_loopback_socket_addr(addr) {
                return Err(err(
                    find_line(source, addr),
                    format!("metrics_listen must be loopback only (127.0.0.1 / [::1]:port / localhost:port), got `{addr}`"),
                ));
            }
        }
    }

    if cfg.acme.enabled {
        let directory = crate::acme::directory_url(&cfg.acme.directory);
        let uri = directory.parse::<http::Uri>().ok();
        if !uri.as_ref().is_some_and(|u| {
            u.scheme_str() == Some("https")
                && u.host().is_some()
                && !u.authority().is_some_and(|a| a.as_str().contains('@'))
        }) {
            return Err(err(
                find_line(source, "directory"),
                "acme.directory must resolve to an absolute HTTPS URI without credentials",
            ));
        }
        if cfg
            .acme
            .ca_bundle
            .as_ref()
            .is_some_and(|p| p.trim().is_empty())
        {
            return Err(err(
                find_line(source, "ca_bundle"),
                "acme.ca_bundle must not be empty",
            ));
        }
        if cfg.acme.domains.is_empty() {
            return Err(err(
                find_line(source, "[acme]"),
                "acme.enabled requires at least one domain",
            ));
        }
        if !cfg.acme.email.is_empty() && !email_re().is_match(&cfg.acme.email) {
            return Err(err(
                find_line(source, &cfg.acme.email),
                format!("invalid acme.email `{}`", cfg.acme.email),
            ));
        }
        for d in &cfg.acme.domains {
            if !valid_acme_domain(d) {
                return Err(err(
                    find_line(source, d),
                    format!("invalid acme domain `{d}`"),
                ));
            }
        }
        if cfg.acme.renew_days_before == 0 || cfg.acme.renew_days_before > 90 {
            return Err(err(
                find_line(source, "renew_days_before").max(find_line(source, "[acme]")),
                "acme.renew_days_before must be 1..=90",
            ));
        }
        if cfg.acme.dns_propagation_wait_secs > 3600 {
            return Err(err(
                find_line(source, "dns_propagation_wait_secs").max(find_line(source, "[acme]")),
                "acme.dns_propagation_wait_secs must be 0..=3600",
            ));
        }
        match cfg.acme.dns_provider.as_str() {
            "file" | "cloudflare" | "webhook" => {}
            other => {
                return Err(err(
                    find_line(source, other),
                    format!("unknown dns_provider `{other}` (expected file|cloudflare|webhook)"),
                ));
            }
        }
        if cfg.acme.dns_provider == "webhook" {
            let uri = cfg.acme.dns_webhook_url.parse::<http::Uri>().ok();
            if !uri.as_ref().is_some_and(|u| {
                u.scheme_str() == Some("https")
                    && u.host().is_some()
                    && !u.authority().is_some_and(|a| a.as_str().contains('@'))
            }) {
                return Err(err(
                    find_line(source, "dns_webhook_url"),
                    "acme.dns_webhook_url requires an absolute HTTPS URI without credentials",
                ));
            }
            if cfg
                .acme
                .dns_ca_bundle
                .as_ref()
                .is_some_and(|p| p.trim().is_empty())
            {
                return Err(err(
                    find_line(source, "dns_ca_bundle"),
                    "acme.dns_ca_bundle must not be empty",
                ));
            }
        }
        if cfg.acme.dns_provider == "cloudflare" {
            let token_env = std::env::var("SEDAT_CLOUDFLARE_API_TOKEN")
                .ok()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            let token_cfg = cfg
                .acme
                .cloudflare_api_token
                .as_ref()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false);
            if !token_env && !token_cfg {
                return Err(err(
                    find_line(source, "cloudflare_api_token").max(find_line(source, "[acme]")),
                    "acme.dns_provider=cloudflare requires SEDAT_CLOUDFLARE_API_TOKEN or acme.cloudflare_api_token",
                ));
            }
        }
    }

    // Both cert_path and key_path unset is allowed (boots with bundled/self-signed
    // TLS or ACME); setting only one half of the pair is rejected fail-closed.
    let has_cert = cfg
        .tls
        .cert_path
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_key = cfg
        .tls
        .key_path
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if has_cert != has_key {
        return Err(err(
            find_line(source, "[tls]"),
            "tls.cert_path and tls.key_path must both be set or both empty",
        ));
    }

    for host in &cfg.routes.hosts {
        if !host_re().is_match(&host.host) {
            return Err(err(
                find_line(source, &host.host),
                format!("invalid host `{}`", host.host),
            ));
        }
        if host.paths.is_empty() {
            return Err(err(
                find_line(source, &host.host),
                format!("host `{}` has no paths", host.host),
            ));
        }
        for p in &host.paths {
            if !p.prefix.starts_with('/') || !path_re().is_match(&p.prefix) {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!("invalid path prefix `{}`", p.prefix),
                ));
            }
            if p.prefix.contains("..") {
                return Err(err(
                    find_line(source, &p.prefix),
                    "path prefix must not contain `..`",
                ));
            }
            if !upstream_re().is_match(&p.upstream) {
                return Err(err(
                    find_line(source, &p.upstream),
                    format!("invalid upstream URL `{}`", p.upstream),
                ));
            }
            for u in &p.upstreams {
                if !upstream_re().is_match(u) {
                    return Err(err(
                        find_line(source, u),
                        format!("invalid upstreams URL `{u}`"),
                    ));
                }
            }
            if p.upstreams.len() > 32 {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!("routes path `{}` has more than 32 upstreams", p.prefix),
                ));
            }
            let policy = p.upstream_policy.trim().to_ascii_lowercase();
            if !matches!(
                policy.as_str(),
                "first" | "rr" | "round_robin" | "round-robin" | "random"
            ) {
                return Err(err(
                    find_line(source, &p.upstream_policy),
                    format!(
                        "invalid upstream_policy `{}` (need first|rr|random)",
                        p.upstream_policy
                    ),
                ));
            }
            let health_method = p.upstream_health_method.trim().to_ascii_lowercase();
            if !matches!(health_method.as_str(), "tcp" | "head" | "get" | "") {
                return Err(err(
                    find_line(source, &p.upstream_health_method),
                    format!(
                        "invalid upstream_health_method `{}` (need tcp|head|get)",
                        p.upstream_health_method
                    ),
                ));
            }
            if p.upstream_health_interval_secs > 0 && p.upstream_health_timeout_secs == 0 {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!(
                        "routes path `{}` upstream_health_timeout_secs must be > 0 when health is enabled",
                        p.prefix
                    ),
                ));
            }
            if !p.upstream_health_path.is_empty()
                && (!p.upstream_health_path.starts_with('/')
                    || p.upstream_health_path
                        .bytes()
                        .any(|b| b <= 0x20 || b >= 0x7f))
            {
                return Err(err(
                    find_line(source, &p.upstream_health_path),
                    "upstream_health_path must be empty or start with `/` using visible ASCII without whitespace/CR/LF",
                ));
            }
            if p.retry_methods.len() > 16 {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!("routes path `{}` has more than 16 retry_methods", p.prefix),
                ));
            }
            for m in &p.retry_methods {
                if m.trim().is_empty() || m.len() > 16 {
                    return Err(err(
                        find_line(source, m),
                        format!("invalid retry_methods entry `{m}`"),
                    ));
                }
            }
            let pool_members: Vec<&str> = if p.upstreams.is_empty() {
                vec![p.upstream.as_str()]
            } else {
                p.upstreams.iter().map(String::as_str).collect()
            };
            let all_https = pool_members.iter().all(|u| u.starts_with("https://"));
            let has_cert = !p.upstream_mtls_cert.trim().is_empty();
            let has_key = !p.upstream_mtls_key.trim().is_empty();
            let has_ca = !p.upstream_mtls_ca.trim().is_empty();
            if has_cert != has_key {
                return Err(err(
                    find_line(
                        source,
                        if has_cert {
                            &p.upstream_mtls_cert
                        } else {
                            &p.upstream_mtls_key
                        },
                    ),
                    "upstream_mtls_cert and upstream_mtls_key must both be set or both empty",
                ));
            }
            if (has_cert || has_ca) && !all_https {
                return Err(err(
                    find_line(source, &p.upstream),
                    "upstream_mtls_* requires https:// upstream (default remains http://)",
                ));
            }
            if has_cert {
                if !Path::new(p.upstream_mtls_cert.trim()).is_file() {
                    return Err(err(
                        find_line(source, &p.upstream_mtls_cert),
                        format!(
                            "upstream_mtls_cert file not found: {}",
                            p.upstream_mtls_cert.trim()
                        ),
                    ));
                }
                if !Path::new(p.upstream_mtls_key.trim()).is_file() {
                    return Err(err(
                        find_line(source, &p.upstream_mtls_key),
                        format!(
                            "upstream_mtls_key file not found: {}",
                            p.upstream_mtls_key.trim()
                        ),
                    ));
                }
            }
            if has_ca && !Path::new(p.upstream_mtls_ca.trim()).is_file() {
                return Err(err(
                    find_line(source, &p.upstream_mtls_ca),
                    format!(
                        "upstream_mtls_ca file not found: {}",
                        p.upstream_mtls_ca.trim()
                    ),
                ));
            }
            if p.response_headers.len() > 32 {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!(
                        "routes path `{}` has more than 32 response_headers",
                        p.prefix
                    ),
                ));
            }
            for h in &p.response_headers {
                let name = h.name.trim();
                let value = h.value.trim();
                if !crate::proxy::valid_header_name(name) {
                    return Err(err(
                        find_line(source, &h.name),
                        format!("invalid response_headers name `{name}`"),
                    ));
                }
                if is_forbidden_fixed_header(name) {
                    return Err(err(
                        find_line(source, &h.name),
                        format!("response_headers name `{name}` is reserved/hop-by-hop"),
                    ));
                }
                if !crate::proxy::is_safe_header_value(value) {
                    return Err(err(
                        find_line(source, &h.name),
                        format!(
                            "response_headers `{name}` value must be printable ASCII without CR/LF"
                        ),
                    ));
                }
                if value.len() > 8_192 {
                    return Err(err(
                        find_line(source, &h.name),
                        format!("response_headers `{name}` value exceeds 8192 bytes"),
                    ));
                }
            }
            for entry in &p.upstream_allowlist {
                if !is_allowlist_entry(entry) {
                    return Err(err(
                        find_line(source, entry),
                        format!(
                            "invalid upstream_allowlist entry `{entry}` (need IP/CIDR or hostname)"
                        ),
                    ));
                }
            }
            if let Some(0) = p.max_body_bytes {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!(
                        "routes path `{}` max_body_bytes must be > 0 when set",
                        p.prefix
                    ),
                ));
            }
            if let Some(0) = p.request_timeout_secs {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!(
                        "routes path `{}` request_timeout_secs must be > 0 when set",
                        p.prefix
                    ),
                ));
            }
            if let Some(0) = p.response_timeout_secs {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!(
                        "routes path `{}` response_timeout_secs must be > 0 when set",
                        p.prefix
                    ),
                ));
            }
            if let Some(0) = p.response_idle_timeout_secs {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!(
                        "routes path `{}` response_idle_timeout_secs must be > 0 when set",
                        p.prefix
                    ),
                ));
            }
            for entry in &p.client_allowlist {
                if !is_cidr_entry(entry) {
                    return Err(err(
                        find_line(source, entry),
                        format!(
                            "invalid client_allowlist entry `{entry}` (need IP or CIDR, no hostnames)"
                        ),
                    ));
                }
            }
            for entry in &p.client_denylist {
                if !is_cidr_entry(entry) {
                    return Err(err(
                        find_line(source, entry),
                        format!(
                            "invalid client_denylist entry `{entry}` (need IP or CIDR, no hostnames)"
                        ),
                    ));
                }
            }
            if let Some(0) = p.rate_limit_per_ip {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!(
                        "routes path `{}` rate_limit_per_ip must be > 0 when set",
                        p.prefix
                    ),
                ));
            }
            if let Some(0) = p.rate_limit_burst {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!(
                        "routes path `{}` rate_limit_burst must be > 0 when set",
                        p.prefix
                    ),
                ));
            }
            if p.upstream_health_fail_threshold == 0 {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!(
                        "routes path `{}` upstream_health_fail_threshold must be > 0",
                        p.prefix
                    ),
                ));
            }
            if p.upstream_health_recover_threshold == 0 {
                return Err(err(
                    find_line(source, &p.prefix),
                    format!(
                        "routes path `{}` upstream_health_recover_threshold must be > 0",
                        p.prefix
                    ),
                ));
            }
            if !p.proxy_protocol_outbound.is_empty()
                && !matches!(p.proxy_protocol_outbound.as_str(), "off" | "v1" | "v2")
            {
                return Err(err(
                    find_line(source, &p.proxy_protocol_outbound),
                    format!(
                        "routes path `{}` proxy_protocol_outbound must be off|v1|v2, got `{}`",
                        p.prefix, p.proxy_protocol_outbound
                    ),
                ));
            }
        }
    }

    validate_passthrough(cfg, source)?;

    if cfg.limits.max_connections == 0 {
        return Err(err(1, "limits.max_connections must be > 0"));
    }
    if cfg.limits.ban_after_rate_limit_strikes > 0 && cfg.limits.ban_duration_secs == 0 {
        return Err(err(
            find_line(source, "ban_duration_secs"),
            "limits.ban_duration_secs must be > 0 when ban_after_rate_limit_strikes > 0",
        ));
    }
    if !crate::audit::valid_audit_path(&cfg.limits.ban_share_path) {
        return Err(err(
            find_line(source, &cfg.limits.ban_share_path),
            "limits.ban_share_path must be empty or a local file path",
        ));
    }
    if !crate::audit::valid_audit_path(&cfg.limits.ban_share_secret_file) {
        return Err(err(
            find_line(source, &cfg.limits.ban_share_secret_file),
            "limits.ban_share_secret_file must be empty or a local file path",
        ));
    }
    if !cfg.limits.ban_share_path.trim().is_empty() {
        // Fail-closed: path requires a secret from env / file / inline.
        let env_ok = std::env::var("SEDAT_BAN_SHARE_SECRET")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let file_ok = {
            let f = cfg.limits.ban_share_secret_file.trim();
            !f.is_empty()
                && std::fs::read_to_string(f)
                    .map(|c| !c.trim().is_empty())
                    .unwrap_or(false)
        };
        let inline_ok = !cfg.limits.ban_share_secret.trim().is_empty();
        if !env_ok && !file_ok && !inline_ok {
            return Err(err(
                find_line(source, "ban_share_path"),
                "limits.ban_share_path requires SEDAT_BAN_SHARE_SECRET, ban_share_secret_file, or ban_share_secret (fail-closed)",
            ));
        }
    }
    if cfg.experimental.h3 && !cfg!(feature = "http3") {
        // Allow config parse; runtime will warn and refuse to enable.
    }

    Ok(())
}

/// True if `s` is a valid IP/CIDR or hostname token for allowlists / pins.
#[must_use]
pub fn is_allowlist_entry(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    parse_cidr(t).is_ok() || host_re().is_match(t)
}

/// Parse `a.b.c.d/nn` or single IP as /32.
pub fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    if let Some((ip, prefix)) = s.split_once('/') {
        let addr = IpAddr::from_str(ip.trim()).map_err(|e| e.to_string())?;
        let p: u8 = prefix.trim().parse().map_err(|e| format!("{e}"))?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if p > max {
            return Err(format!("prefix {p} too large for {addr}"));
        }
        Ok((addr, p))
    } else {
        let addr = IpAddr::from_str(s.trim()).map_err(|e| e.to_string())?;
        let p = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Ok((addr, p))
    }
}

/// Normalize IPv4-mapped IPv6 (`::ffff:a.b.c.d`) to IPv4 so `[::]` listeners
/// match IPv4 CIDR / ban entries (Kap. 28).
#[must_use]
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

/// Check whether `ip` is inside any CIDR string in `list`.
#[must_use]
pub fn ip_in_allowlist(ip: IpAddr, list: &[String]) -> bool {
    let ip = canonical_ip(ip);
    list.iter().any(|c| match parse_cidr(c) {
        Ok((net, prefix)) => ip_in_cidr(ip, net, prefix),
        Err(_) => false,
    })
}

/// True if `s` is a bare IP or CIDR (no hostnames — for client net filters).
#[must_use]
pub fn is_cidr_entry(s: &str) -> bool {
    parse_cidr(s.trim()).is_ok()
}

/// Per-route client filter (S-06): denylist first, then optional allowlist.
///
/// - Empty allow + empty deny → allow everyone.
/// - Deny match → reject.
/// - Non-empty allow without match → reject.
#[must_use]
pub fn client_net_allowed(ip: IpAddr, allowlist: &[String], denylist: &[String]) -> bool {
    let ip = canonical_ip(ip);
    if !denylist.is_empty() && ip_in_allowlist(ip, denylist) {
        return false;
    }
    if allowlist.is_empty() {
        return true;
    }
    ip_in_allowlist(ip, allowlist)
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    let p = prefix.min(32);
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn ipv6_in_cidr(ip: Ipv6Addr, net: Ipv6Addr, prefix: u8) -> bool {
    let p = prefix.min(128);
    let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

/// True if `ip` lies in `net`/`prefix`.
#[must_use]
pub fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match net {
        IpAddr::V4(net_v4) => match canonical_ip(ip) {
            IpAddr::V4(ip_v4) => ipv4_in_cidr(ip_v4, net_v4, prefix),
            IpAddr::V6(_) => false,
        },
        IpAddr::V6(net_v6) => {
            if let Some(net_v4) = net_v6.to_ipv4_mapped() {
                if prefix >= 96 {
                    let p4 = (prefix - 96).min(32);
                    return match canonical_ip(ip) {
                        IpAddr::V4(ip_v4) => ipv4_in_cidr(ip_v4, net_v4, p4),
                        IpAddr::V6(_) => false,
                    };
                }
                let ip_v6 = match ip {
                    IpAddr::V6(v6) => v6,
                    IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                };
                return ipv6_in_cidr(ip_v6, net_v6, prefix);
            }
            match canonical_ip(ip) {
                IpAddr::V6(ip_v6) => ipv6_in_cidr(ip_v6, net_v6, prefix),
                IpAddr::V4(_) => false,
            }
        }
    }
}

/// `[[passthrough]]` rules. Empty list is valid and changes nothing at runtime.
fn validate_passthrough(cfg: &SedatConfig, source: &str) -> Result<(), ValidationError> {
    let mut seen = std::collections::HashSet::new();
    if cfg.tls.require_pq_kex && !cfg.passthrough.is_empty() {
        let names: Vec<&str> = cfg.passthrough.iter().map(|p| p.sni.as_str()).collect();
        tracing::warn!(
            names = ?names,
            "require_pq_kex is not enforced for passthrough names (sedat does not terminate them)"
        );
    }
    for entry in &cfg.passthrough {
        let sni = entry.sni.trim();
        if sni != entry.sni
            || sni != sni.to_ascii_lowercase()
            || sni.contains('*')
            || !host_re().is_match(sni)
        {
            return Err(err(
                find_line(source, &entry.sni),
                format!(
                    "passthrough sni `{sni}` must be an exact lowercase name without a wildcard"
                ),
            ));
        }
        if !seen.insert(sni.to_string()) {
            return Err(err(
                find_line(source, sni),
                format!("duplicate passthrough sni `{sni}`"),
            ));
        }
        if cfg
            .routes
            .hosts
            .iter()
            .any(|h| h.host.eq_ignore_ascii_case(sni))
        {
            return Err(err(
                find_line(source, sni),
                format!("passthrough sni `{sni}` is also a routes host"),
            ));
        }
        if cfg.acme.domains.iter().any(|d| d.eq_ignore_ascii_case(sni)) {
            return Err(err(
                find_line(source, sni),
                format!("passthrough sni `{sni}` is also an acme domain"),
            ));
        }
        match entry.proxy_protocol_outbound.as_str() {
            "off" | "v2" => {}
            other => {
                return Err(err(
                    find_line(source, other),
                    format!("passthrough proxy_protocol_outbound must be off|v2, got `{other}`"),
                ));
            }
        }
        if entry.max_connections == 0 || entry.max_connections > 100_000 {
            return Err(err(
                find_line(source, &entry.sni),
                "passthrough max_connections must be 1..=100000",
            ));
        }
        if entry.connect_timeout_secs == 0 || entry.connect_timeout_secs > 120 {
            return Err(err(
                find_line(source, &entry.sni),
                "passthrough connect_timeout_secs must be 1..=120",
            ));
        }
        if entry.idle_timeout_secs == 0 || entry.idle_timeout_secs > 86_400 {
            return Err(err(
                find_line(source, &entry.sni),
                "passthrough idle_timeout_secs must be 1..=86400",
            ));
        }
        if entry.max_duration_secs == 0 || entry.max_duration_secs > 604_800 {
            return Err(err(
                find_line(source, &entry.sni),
                "passthrough max_duration_secs must be 1..=604800",
            ));
        }
        if entry.client_allowlist.len() > 64 || entry.client_denylist.len() > 64 {
            return Err(err(
                find_line(source, &entry.sni),
                "passthrough client allow/deny lists are capped at 64 entries",
            ));
        }
        for cidr in entry
            .client_allowlist
            .iter()
            .chain(entry.client_denylist.iter())
        {
            if !is_cidr_entry(cidr) {
                return Err(err(
                    find_line(source, cidr),
                    format!("invalid passthrough client net entry `{cidr}`"),
                ));
            }
        }
        if entry.upstream_allowlist.len() > 64 {
            return Err(err(
                find_line(source, &entry.sni),
                "passthrough upstream_allowlist is capped at 64 entries",
            ));
        }
        for pin in &entry.upstream_allowlist {
            if !is_allowlist_entry(pin) {
                return Err(err(
                    find_line(source, pin),
                    format!("invalid passthrough upstream_allowlist entry `{pin}`"),
                ));
            }
        }
        let (host, port) = parse_passthrough_upstream(&entry.upstream).ok_or_else(|| {
            err(
                find_line(source, &entry.upstream),
                format!(
                    "passthrough upstream `{}` must be host:port",
                    entry.upstream
                ),
            )
        })?;
        if port == 0 {
            return Err(err(
                find_line(source, &entry.upstream),
                "passthrough upstream port must be 1..=65535",
            ));
        }
        let loopback_name = host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if !loopback_name && entry.upstream_allowlist.is_empty() {
            return Err(err(
                find_line(source, &entry.upstream),
                "passthrough upstream must be loopback, or set upstream_allowlist",
            ));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if !ip.is_loopback()
                && !entry.upstream_allowlist.is_empty()
                && !ip_in_allowlist(ip, &entry.upstream_allowlist)
            {
                return Err(err(
                    find_line(source, &entry.upstream),
                    format!("passthrough upstream `{host}` is outside upstream_allowlist"),
                ));
            }
        }
    }
    Ok(())
}

/// Split `host:port` or `[ipv6]:port`.
fn parse_passthrough_upstream(raw: &str) -> Option<(String, u16)> {
    let raw = raw.trim();
    if raw.is_empty() || raw.contains("://") {
        return None;
    }
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        (host.to_string(), port)
    } else {
        let (host, port) = raw.rsplit_once(':')?;
        (host.to_string(), port)
    };
    if host.is_empty() || host.contains('/') || host.contains(' ') {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_toml;

    #[test]
    fn rejects_bad_host() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "bad host!!"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
"#;
        let err = parse_toml(toml).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("invalid host") || msg.contains("validation"),
            "{msg}"
        );
    }

    #[test]
    fn rejects_path_traversal_prefix() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "localhost"
[[routes.hosts.paths]]
prefix = "/../secret"
upstream = "http://127.0.0.1:9080"
"#;
        let err = parse_toml(toml).unwrap_err();
        assert!(err.to_string().contains(".."), "{err}");
    }

    #[test]
    fn cidr_allowlist() {
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(ip_in_allowlist(ip, &["10.0.0.0/8".into()]));
        assert!(!ip_in_allowlist(ip, &["192.168.0.0/16".into()]));
    }

    #[test]
    fn cidr_v4_mapped_v6_no_panic() {
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        let mapped: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
        assert!(ip_in_allowlist(ip, &["::ffff:10.0.0.0/104".into()]));
        assert!(ip_in_allowlist(mapped, &["::ffff:10.0.0.0/104".into()]));
        assert!(ip_in_allowlist(ip, &["::ffff:10.1.2.3/128".into()]));
        assert!(!ip_in_allowlist(ip, &["::ffff:192.168.0.0/112".into()]));
        assert!(ip_in_allowlist(ip, &["::ffff:10.0.0.0/80".into()]));
        assert!(!ip_in_allowlist(ip, &["::/0".into()]));
        assert!(ip_in_allowlist(
            "2001:db8::1".parse().unwrap(),
            &["::/0".into()]
        ));
    }

    #[test]
    fn accepts_wildcard_acme_domain() {
        let toml = r#"
schema_version = 1
[acme]
enabled = true
directory = "staging"
domains = ["example.com", "*.example.com"]
dns_provider = "file"
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
"#;
        parse_toml(toml).expect("wildcard ACME domain should validate");
    }

    #[test]
    fn rejects_partial_tls_cert_without_key() {
        let toml = r#"
schema_version = 1
[tls]
enabled = true
cert_path = "/etc/sedat/cert.pem"
[[routes.hosts]]
host = "localhost"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
"#;
        let err = parse_toml(toml).unwrap_err();
        assert!(err.to_string().contains("cert_path"), "{err}");
    }

    #[test]
    fn rejects_health_path_with_crlf() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "localhost"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
upstream_health_path = "/health HTTP/1.1\r\nX-Inject: 1"
"#;
        let err = parse_toml(toml).unwrap_err();
        assert!(err.to_string().contains("upstream_health_path"), "{err}");
    }

    #[test]
    fn allowlist_entry_accepts_hostname() {
        assert!(is_allowlist_entry("10.0.0.0/8"));
        assert!(is_allowlist_entry("127.0.0.1"));
        assert!(is_allowlist_entry("backend.internal"));
        assert!(is_allowlist_entry("localhost"));
        assert!(!is_allowlist_entry("bad host!!"));
        assert!(!is_allowlist_entry(""));
    }

    #[test]
    fn allows_hostname_in_upstream_allowlist() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "localhost"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
upstream_allowlist = ["backend.internal", "10.0.0.0/8"]
upstream_dns_refresh_secs = 30
"#;
        parse_toml(toml).expect("hostname pin should validate");
    }

    #[test]
    fn allows_https_upstream_without_mtls() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "localhost"
[[routes.hosts.paths]]
prefix = "/"
upstream = "https://127.0.0.1:9443"
"#;
        parse_toml(toml).expect("https upstream should validate");
    }

    #[test]
    fn rejects_mtls_on_http_upstream() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "localhost"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
upstream_mtls_cert = "/tmp/client.crt"
upstream_mtls_key = "/tmp/client.key"
"#;
        let err = parse_toml(toml).unwrap_err();
        assert!(
            err.to_string().contains("https://") || err.to_string().contains("upstream_mtls"),
            "{err}"
        );
    }

    #[test]
    fn rejects_webhook_without_url() {
        let toml = r#"
schema_version = 1
[acme]
enabled = true
directory = "staging"
domains = ["example.com"]
dns_provider = "webhook"
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
"#;
        let err = parse_toml(toml).unwrap_err();
        assert!(err.to_string().contains("dns_webhook_url"), "{err}");
    }

    #[test]
    fn rejects_insecure_webhook_urls() {
        for url in [
            "http://hooks.example/dns",
            "/dns",
            "https://user@hooks.example/dns",
        ] {
            let config = format!(
                r#"
schema_version = 1
[acme]
enabled = true
directory = "staging"
domains = ["example.com"]
dns_provider = "webhook"
dns_webhook_url = "{url}"
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
"#
            );
            let err = parse_toml(&config).unwrap_err();
            assert!(err.to_string().contains("dns_webhook_url"), "{err}");
        }
    }

    #[test]
    fn rejects_cloudflare_without_token() {
        let toml = r#"
schema_version = 1
[acme]
enabled = true
directory = "staging"
domains = ["example.com"]
dns_provider = "cloudflare"
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
"#;
        let err = parse_toml(toml).unwrap_err();
        assert!(
            err.to_string().contains("cloudflare") || err.to_string().contains("token"),
            "{err}"
        );
    }

    #[test]
    fn accepts_webhook_with_url() {
        let toml = r#"
schema_version = 1
[acme]
enabled = true
directory = "staging"
domains = ["example.com"]
dns_provider = "webhook"
dns_webhook_url = "https://hooks.example/dns"
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
"#;
        parse_toml(toml).expect("webhook with url should validate");
    }

    #[test]
    fn accepts_route_response_headers() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
response_headers = [
  { name = "Cache-Control", value = "no-store" },
  { name = "Content-Security-Policy", value = "default-src 'none'" },
]
"#;
        parse_toml(toml).expect("route response_headers should validate");
    }

    #[test]
    fn accepts_route_limit_overrides() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/download"
upstream = "http://127.0.0.1:9080"
max_body_bytes = 52428800
request_timeout_secs = 120
response_timeout_secs = 600
"#;
        let cfg = parse_toml(toml).expect("route limit overrides should validate");
        let p = &cfg.routes.hosts[0].paths[0];
        assert_eq!(p.max_body_bytes, Some(52_428_800));
        assert_eq!(p.request_timeout_secs, Some(120));
        assert_eq!(p.response_timeout_secs, Some(600));
    }

    #[test]
    fn rejects_zero_route_max_body() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
max_body_bytes = 0
"#;
        let err = parse_toml(toml).unwrap_err();
        assert!(err.to_string().contains("max_body_bytes"), "{err}");
    }

    #[test]
    fn accepts_route_client_net_filters() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/admin"
upstream = "http://127.0.0.1:9080"
client_allowlist = ["10.0.0.0/8", "192.168.1.10"]
client_denylist = ["10.0.0.1"]
"#;
        let cfg = parse_toml(toml).expect("client net filters should validate");
        let p = &cfg.routes.hosts[0].paths[0];
        assert_eq!(p.client_allowlist.len(), 2);
        assert_eq!(p.client_denylist.len(), 1);
    }

    #[test]
    fn accepts_upstream_pool_health_retry() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
upstreams = ["http://127.0.0.1:9080", "http://127.0.0.1:9081"]
upstream_policy = "rr"
upstream_health_interval_secs = 5
upstream_health_method = "tcp"
retry_max = 2
retry_backoff_ms = 50
retry_methods = ["GET", "HEAD"]
"#;
        let cfg = parse_toml(toml).expect("pool/health/retry should validate");
        let p = &cfg.routes.hosts[0].paths[0];
        assert_eq!(p.upstreams.len(), 2);
        assert_eq!(p.upstream_policy, "rr");
        assert_eq!(p.retry_max, 2);
    }

    #[test]
    fn rejects_bad_upstream_policy() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
upstream_policy = "least_conn"
"#;
        let err = parse_toml(toml).unwrap_err();
        assert!(err.to_string().contains("upstream_policy"), "{err}");
    }

    #[test]
    fn rejects_hostname_in_client_allowlist() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
client_allowlist = ["backend.internal"]
"#;
        let err = parse_toml(toml).unwrap_err();
        assert!(err.to_string().contains("client_allowlist"), "{err}");
    }

    #[test]
    fn client_net_allowed_deny_and_allow() {
        let ip: IpAddr = "10.1.2.3".parse().unwrap();
        assert!(client_net_allowed(ip, &[], &[]));
        assert!(!client_net_allowed(ip, &[], &["10.0.0.0/8".into()]));
        assert!(client_net_allowed(ip, &["10.0.0.0/8".into()], &[]));
        assert!(!client_net_allowed(ip, &["192.168.0.0/16".into()], &[]));
        // denylist wins even if also in allowlist
        assert!(!client_net_allowed(
            ip,
            &["10.0.0.0/8".into()],
            &["10.1.2.3".into()]
        ));
    }

    #[test]
    fn canonical_ip_maps_v4_mapped_v6() {
        let mapped: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
        let v4: IpAddr = "10.1.2.3".parse().unwrap();
        assert_eq!(canonical_ip(mapped), v4);
        assert!(client_net_allowed(mapped, &["10.0.0.0/8".into()], &[]));
        assert!(!client_net_allowed(mapped, &[], &["10.1.2.3".into()]));
    }

    #[test]
    fn rejects_hop_by_hop_response_header() {
        let toml = r#"
schema_version = 1
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
response_headers = [
  { name = "Transfer-Encoding", value = "chunked" },
]
"#;
        let err = parse_toml(toml).unwrap_err();
        assert!(
            err.to_string().contains("reserved") || err.to_string().contains("hop"),
            "{err}"
        );
    }

    #[test]
    fn route_proxy_override_rejects_unknown_mode() {
        let bad = r#"
schema_version = 1
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/api/"
upstream = "http://127.0.0.1:9"
strip_prefix = false
proxy_protocol_outbound = "v3"
"#;
        let err = parse_toml(bad).unwrap_err();
        assert!(err.to_string().contains("proxy_protocol_outbound"), "{err}");

        let ok = r#"
schema_version = 1
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/api/"
upstream = "http://127.0.0.1:9"
strip_prefix = false
proxy_protocol_outbound = "off"
"#;
        let cfg = parse_toml(ok).unwrap();
        assert!(!cfg.routes.hosts[0].paths[0].strip_prefix);
        assert_eq!(cfg.routes.hosts[0].paths[0].proxy_protocol_outbound, "off");
    }

    #[test]
    fn passthrough_rejects_route_collision_and_accepts_loopback() {
        let bad = r#"
schema_version = 1
[[routes.hosts]]
host = "telemetry.example"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9"
[[passthrough]]
sni = "telemetry.example"
upstream = "127.0.0.1:4443"
"#;
        let err = parse_toml(bad).unwrap_err();
        assert!(err.to_string().contains("also a routes host"), "{err}");

        let ok = r#"
schema_version = 1
[[passthrough]]
sni = "telemetry.example"
upstream = "127.0.0.1:4443"
"#;
        let cfg = parse_toml(ok).expect("loopback passthrough");
        assert_eq!(cfg.passthrough[0].proxy_protocol_outbound, "off");
        assert_eq!(cfg.passthrough[0].max_connections, 256);
    }
}
