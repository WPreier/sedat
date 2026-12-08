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
//! Edge-owned browser security response headers and per-route fixed headers.

use http::{HeaderName, HeaderValue, Response};

use crate::config::{FixedResponseHeader, SecurityHeadersConfig};

/// Apply configured security headers onto a client response.
///
/// When enabled, configured non-empty values are **inserted** (overwrite).
/// `Strict-Transport-Security` is only set when `on_tls` is true.
pub fn apply_security_headers<B>(
    resp: &mut Response<B>,
    cfg: &SecurityHeadersConfig,
    on_tls: bool,
) {
    if !cfg.enabled {
        return;
    }
    insert(
        resp,
        "content-security-policy",
        &cfg.content_security_policy,
    );
    insert(resp, "permissions-policy", &cfg.permissions_policy);
    insert(resp, "referrer-policy", &cfg.referrer_policy);
    if on_tls {
        insert(
            resp,
            "strict-transport-security",
            &cfg.strict_transport_security,
        );
    }
}

/// Apply per-route fixed response headers (overwrite by name).
pub fn apply_fixed_response_headers<B>(resp: &mut Response<B>, headers: &[FixedResponseHeader]) {
    for h in headers {
        insert(resp, h.name.trim(), h.value.trim());
    }
}

/// Append security headers to a raw HTTP/1 status-line + headers buffer
/// (before the final `\r\n` that terminates the header block).
pub fn append_security_headers_raw(buf: &mut String, cfg: &SecurityHeadersConfig, on_tls: bool) {
    if !cfg.enabled {
        return;
    }
    append_raw(buf, "Content-Security-Policy", &cfg.content_security_policy);
    append_raw(buf, "Permissions-Policy", &cfg.permissions_policy);
    append_raw(buf, "Referrer-Policy", &cfg.referrer_policy);
    if on_tls {
        append_raw(
            buf,
            "Strict-Transport-Security",
            &cfg.strict_transport_security,
        );
    }
}

fn insert<B>(resp: &mut Response<B>, name: &str, value: &str) {
    let value = value.trim();
    if value.is_empty() || !is_safe_header_value(value) {
        return;
    }
    let Ok(name) = HeaderName::from_bytes(name.as_bytes()) else {
        return;
    };
    if let Ok(hv) = HeaderValue::from_str(value) {
        resp.headers_mut().insert(name, hv);
    }
}

fn append_raw(buf: &mut String, name: &str, value: &str) {
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    if !is_safe_header_value(value) {
        return;
    }
    buf.push_str(name);
    buf.push_str(": ");
    buf.push_str(value);
    buf.push_str("\r\n");
}

/// Header values must be visible ASCII without CR/LF (fail-closed omit).
#[must_use]
pub fn is_safe_header_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) && b != b'\r' && b != b'\n')
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body_util::Full;

    fn empty_resp() -> Response<Full<Bytes>> {
        Response::builder()
            .status(200)
            .body(Full::new(Bytes::new()))
            .unwrap()
    }

    #[test]
    fn applies_all_on_tls() {
        let cfg = SecurityHeadersConfig::default();
        let mut resp = empty_resp();
        apply_security_headers(&mut resp, &cfg, true);
        assert!(resp.headers().contains_key("content-security-policy"));
        assert!(resp.headers().contains_key("strict-transport-security"));
        assert!(resp.headers().contains_key("permissions-policy"));
        assert!(resp.headers().contains_key("referrer-policy"));
    }

    #[test]
    fn omits_hsts_on_plaintext() {
        let cfg = SecurityHeadersConfig::default();
        let mut resp = empty_resp();
        apply_security_headers(&mut resp, &cfg, false);
        assert!(resp.headers().contains_key("content-security-policy"));
        assert!(!resp.headers().contains_key("strict-transport-security"));
    }

    #[test]
    fn disabled_skips_all() {
        let mut cfg = SecurityHeadersConfig::default();
        cfg.enabled = false;
        let mut resp = empty_resp();
        apply_security_headers(&mut resp, &cfg, true);
        assert!(resp.headers().is_empty());
    }

    #[test]
    fn empty_value_omits_header() {
        let mut cfg = SecurityHeadersConfig::default();
        cfg.referrer_policy.clear();
        let mut resp = empty_resp();
        apply_security_headers(&mut resp, &cfg, true);
        assert!(!resp.headers().contains_key("referrer-policy"));
        assert!(resp.headers().contains_key("permissions-policy"));
    }

    #[test]
    fn overwrites_upstream() {
        let cfg = SecurityHeadersConfig::default();
        let mut resp = empty_resp();
        resp.headers_mut().insert(
            HeaderName::from_static("referrer-policy"),
            HeaderValue::from_static("unsafe-url"),
        );
        apply_security_headers(&mut resp, &cfg, false);
        assert_eq!(
            resp.headers().get("referrer-policy").unwrap(),
            "strict-origin-when-cross-origin"
        );
    }

    #[test]
    fn rejects_crlf_in_value() {
        assert!(!is_safe_header_value("a\r\nb"));
        assert!(is_safe_header_value("max-age=31536000"));
    }

    #[test]
    fn route_headers_overwrite_security() {
        let cfg = SecurityHeadersConfig::default();
        let mut resp = empty_resp();
        apply_security_headers(&mut resp, &cfg, false);
        apply_fixed_response_headers(
            &mut resp,
            &[FixedResponseHeader {
                name: "Referrer-Policy".into(),
                value: "no-referrer".into(),
            }],
        );
        assert_eq!(
            resp.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
    }
}
