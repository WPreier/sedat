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
//! DNS-01 provider trait and implementations.
//!
//! Built-ins: `file` (default / staging-safe), `cloudflare` (API), `webhook` (generic HTTP).

use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioExecutor;
use serde_json::{json, Value};
use tracing::{debug, info};

/// Env override for Cloudflare API token (wins over config when non-empty).
pub const CLOUDFLARE_TOKEN_ENV: &str = "SEDAT_CLOUDFLARE_API_TOKEN";
/// Env override for webhook bearer token.
pub const WEBHOOK_BEARER_ENV: &str = "SEDAT_DNS_WEBHOOK_BEARER";

/// Per-call timeout for outbound DNS-01 provider HTTPS calls.
const DNS_HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound on DNS-01 HTTP response body bytes (prevents OOM on rogue/broken API).
const DNS_HTTP_MAX_BODY: usize = 1024 * 1024;

/// Async DNS-01 challenge provider.
pub trait DnsProvider: Send + Sync {
    /// Present TXT record for `_acme-challenge.{domain}`.
    fn present<'a>(
        &'a self,
        domain: &'a str,
        token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    /// Clean up TXT record.
    fn cleanup<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

/// Result of one DNS HTTP call: `(status, body)`.
pub type DnsHttpResult = Result<(u16, String), String>;

/// Minimal HTTP surface used by API-backed DNS providers (injectable for tests).
pub trait DnsHttpTransport: Send + Sync {
    /// Perform one HTTP request; return status + body text.
    fn send<'a>(
        &'a self,
        method: Method,
        url: &'a str,
        headers: Vec<(String, String)>,
        body: Option<String>,
    ) -> Pin<Box<dyn Future<Output = DnsHttpResult> + Send + 'a>>;
}

/// Production HTTPS client (native roots).
pub struct HyperDnsTransport {
    client: HyperClient<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl HyperDnsTransport {
    /// Build a TLS-verifying HTTPS client.
    pub fn try_new() -> Result<Self, String> {
        Self::try_new_with_ca(None)
    }

    /// Build the same verified HTTPS connector with an explicit optional trust bundle.
    pub fn try_new_with_ca(ca_bundle: Option<&str>) -> Result<Self, String> {
        let https = super::http_client::acme_https_connector(ca_bundle)?;
        Ok(Self {
            client: HyperClient::builder(TokioExecutor::new()).build(https),
        })
    }
}

impl DnsHttpTransport for HyperDnsTransport {
    fn send<'a>(
        &'a self,
        method: Method,
        url: &'a str,
        headers: Vec<(String, String)>,
        body: Option<String>,
    ) -> Pin<Box<dyn Future<Output = DnsHttpResult> + Send + 'a>> {
        Box::pin(async move {
            super::http_client::require_https(url)?;
            let payload = body.unwrap_or_default();
            let mut builder = Request::builder().method(method).uri(url);
            for (k, v) in &headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            if builder
                .headers_ref()
                .and_then(|h| h.get(http::header::USER_AGENT))
                .is_none()
            {
                builder = builder.header(
                    http::header::USER_AGENT,
                    HeaderValue::from_static("sedat-acme-dns/0.1"),
                );
            }
            let req = builder
                .body(Full::new(Bytes::from(payload)))
                .map_err(|e| e.to_string())?;
            tokio::time::timeout(DNS_HTTP_TIMEOUT, async {
                let resp = self.client.request(req).await.map_err(|e| e.to_string())?;
                let status = resp.status().as_u16();
                let collected = Limited::new(resp.into_body(), DNS_HTTP_MAX_BODY)
                    .collect()
                    .await
                    .map_err(|e| format!("DNS HTTP body: {e}"))?;
                let text = String::from_utf8_lossy(collected.to_bytes().as_ref()).into_owned();
                Ok((status, text))
            })
            .await
            .map_err(|_| {
                format!(
                    "DNS HTTP request timed out after {}s",
                    DNS_HTTP_TIMEOUT.as_secs()
                )
            })?
        })
    }
}

fn challenge_domain(domain: &str) -> &str {
    domain
        .strip_prefix("*.")
        .unwrap_or(domain)
        .trim_end_matches('.')
}

/// ACME challenge FQDN for a DNS identifier, with wildcard prefix and trailing dot removed.
pub fn challenge_fqdn(domain: &str) -> String {
    format!("_acme-challenge.{}", challenge_domain(domain))
}

/// Resolve secret: non-empty env wins, else config value.
pub fn resolve_secret(env_key: &str, configured: Option<&str>) -> String {
    if let Ok(v) = std::env::var(env_key) {
        let t = v.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    configured.unwrap_or("").trim().to_string()
}

/// Writes challenge material to a local file for manual/Pebble/mock DNS.
pub struct FileDnsProvider {
    path: PathBuf,
}

impl FileDnsProvider {
    /// Create provider writing to `path`.
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl DnsProvider for FileDnsProvider {
    fn present<'a>(
        &'a self,
        domain: &'a str,
        token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(parent) = self.path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "cannot create DNS challenge directory {}: {e}",
                        parent.display()
                    )
                })?;
            }
            let fqdn = challenge_fqdn(domain);
            let line = format!("{fqdn}. IN TXT \"{token}\"");
            let mut body = if self.path.exists() {
                fs::read_to_string(&self.path).map_err(|e| {
                    format!(
                        "cannot read DNS challenge file {}: {e}",
                        self.path.display()
                    )
                })?
            } else {
                String::new()
            };
            // Apex + wildcard share one FQDN with two TXT values — append, don't replace.
            let already = body.lines().any(|existing| existing.trim() == line);
            if !already {
                if !body.is_empty() && !body.ends_with('\n') {
                    body.push('\n');
                }
                body.push_str(&line);
                body.push('\n');
                fs::write(&self.path, &body).map_err(|e| {
                    format!(
                        "cannot write DNS challenge file {}: {e}",
                        self.path.display()
                    )
                })?;
            }
            info!(file = %self.path.display(), domain, "DNS-01 challenge written (file provider)");
            Ok(())
        })
    }

    fn cleanup<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if !self.path.exists() {
                return Ok(());
            }
            let fqdn = challenge_fqdn(domain);
            let prefix = format!("{fqdn}. IN TXT ");
            let body = fs::read_to_string(&self.path).map_err(|e| {
                format!(
                    "cannot read DNS challenge file {}: {e}",
                    self.path.display()
                )
            })?;
            let kept: String = body
                .lines()
                .filter(|line| {
                    let t = line.trim();
                    t.is_empty() || !t.starts_with(&prefix)
                })
                .fold(String::new(), |mut out, line| {
                    out.push_str(line);
                    out.push('\n');
                    out
                });
            if kept.trim().is_empty() {
                let _ = fs::remove_file(&self.path);
            } else {
                fs::write(&self.path, kept).map_err(|e| {
                    format!(
                        "cannot write DNS challenge file {}: {e}",
                        self.path.display()
                    )
                })?;
            }
            Ok(())
        })
    }
}

/// Cloudflare DNS-01 via API v4 (zone lookup + TXT create/delete).
pub struct CloudflareDnsProvider {
    api_token: String,
    /// Optional zone id; when empty, look up by walking domain labels.
    zone_id: Option<String>,
    /// API base (default `https://api.cloudflare.com/client/v4`); override in tests.
    api_base: String,
    http: Arc<dyn DnsHttpTransport>,
    // Each ACME order has its own provider and tracks only the IDs it created.
    records: tokio::sync::Mutex<HashMap<String, Vec<CloudflareRecord>>>,
}

struct CloudflareRecord {
    zone_id: String,
    id: String,
    content: String,
}

impl CloudflareDnsProvider {
    /// Live provider with Hyper transport.
    pub fn new(api_token: String, zone_id: Option<String>) -> Result<Self, String> {
        Ok(Self {
            api_token,
            zone_id,
            api_base: "https://api.cloudflare.com/client/v4".into(),
            http: Arc::new(HyperDnsTransport::try_new()?),
            records: tokio::sync::Mutex::default(),
        })
    }

    /// Test/injectable constructor.
    pub fn with_transport(
        api_token: String,
        zone_id: Option<String>,
        api_base: impl Into<String>,
        http: Arc<dyn DnsHttpTransport>,
    ) -> Self {
        Self {
            api_token,
            zone_id,
            api_base: api_base.into(),
            http,
            records: tokio::sync::Mutex::default(),
        }
    }

    fn auth_headers(&self) -> Result<Vec<(String, String)>, String> {
        if self.api_token.is_empty() {
            return Err(
                "cloudflare dns provider: missing api token (set SEDAT_CLOUDFLARE_API_TOKEN or acme.cloudflare_api_token)"
                    .into(),
            );
        }
        Ok(vec![
            ("Authorization".into(), format!("Bearer {}", self.api_token)),
            ("Content-Type".into(), "application/json".into()),
        ])
    }

    async fn resolve_zone_id(&self, domain: &str) -> Result<String, String> {
        if let Some(z) = self.zone_id.as_ref().filter(|s| !s.is_empty()) {
            return Ok(z.clone());
        }
        let mut labels: Vec<&str> = challenge_domain(domain).split('.').collect();
        while labels.len() >= 2 {
            let candidate = labels.join(".");
            let url = format!(
                "{}/zones?name={}&status=active",
                self.api_base,
                urlencoding_lite(&candidate)
            );
            let (status, body) = self
                .http
                .send(Method::GET, &url, self.auth_headers()?, None)
                .await?;
            if !(200..300).contains(&status) {
                return Err(format!(
                    "cloudflare zone lookup HTTP {status}: {}",
                    truncate(&body, 200)
                ));
            }
            let v: Value = serde_json::from_str(&body)
                .map_err(|e| format!("cloudflare zone lookup JSON: {e}"))?;
            if v.get("success") == Some(&Value::Bool(false)) {
                return Err(format!(
                    "cloudflare zone lookup failed: {}",
                    truncate(&body, 200)
                ));
            }
            if let Some(id) = v
                .pointer("/result/0/id")
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
            {
                debug!(zone = %candidate, zone_id = id, "cloudflare zone resolved");
                return Ok(id.to_string());
            }
            labels.remove(0);
        }
        Err(format!(
            "cloudflare: no active zone found for domain `{domain}`"
        ))
    }

    async fn delete_record(&self, zone_id: &str, id: &str) -> Result<(), String> {
        let url = format!("{}/zones/{zone_id}/dns_records/{id}", self.api_base);
        let (status, body) = self
            .http
            .send(Method::DELETE, &url, self.auth_headers()?, None)
            .await?;
        if status == StatusCode::NOT_FOUND.as_u16() {
            return Ok(());
        }
        if !(200..300).contains(&status) {
            return Err(format!(
                "cloudflare delete TXT HTTP {status}: {}",
                truncate(&body, 200)
            ));
        }
        let response: Value =
            serde_json::from_str(&body).map_err(|e| format!("cloudflare delete TXT JSON: {e}"))?;
        if response.get("success") != Some(&Value::Bool(true)) {
            return Err(format!(
                "cloudflare delete TXT failed: {}",
                truncate(&body, 200)
            ));
        }
        Ok(())
    }
}

impl DnsProvider for CloudflareDnsProvider {
    fn present<'a>(
        &'a self,
        domain: &'a str,
        token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let fqdn = challenge_fqdn(domain);
            let mut records = self.records.lock().await;
            let challenge_records = records.entry(fqdn.clone()).or_default();
            if challenge_records
                .iter()
                .any(|record| record.content == token)
            {
                return Ok(());
            }

            let zone_id = self.resolve_zone_id(domain).await?;
            let url = format!("{}/zones/{zone_id}/dns_records", self.api_base);
            let payload = json!({
                "type": "TXT",
                "name": fqdn,
                "content": token,
                "ttl": 120,
            })
            .to_string();
            let (status, body) = self
                .http
                .send(Method::POST, &url, self.auth_headers()?, Some(payload))
                .await?;
            if !(200..300).contains(&status) {
                return Err(format!(
                    "cloudflare create TXT HTTP {status}: {}",
                    truncate(&body, 240)
                ));
            }
            let response: Value = serde_json::from_str(&body)
                .map_err(|e| format!("cloudflare create TXT JSON: {e}"))?;
            if response.get("success") != Some(&Value::Bool(true)) {
                return Err(format!(
                    "cloudflare create TXT failed: {}",
                    truncate(&body, 240)
                ));
            }
            let id = response
                .pointer("/result/id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .ok_or("cloudflare create TXT: response has no record ID")?;
            info!(%fqdn, %zone_id, "DNS-01 TXT created (cloudflare)");
            challenge_records.push(CloudflareRecord {
                zone_id,
                id: id.to_owned(),
                content: token.to_owned(),
            });
            Ok(())
        })
    }

    fn cleanup<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let fqdn = challenge_fqdn(domain);
            let mut records = self.records.lock().await;
            let Some(challenge_records) = records.get_mut(&fqdn) else {
                return Ok(());
            };

            // Keep failed deletions available for a repeated cleanup in this order.
            let mut first_error = None;
            let mut index = 0;
            while index < challenge_records.len() {
                let record = &challenge_records[index];
                match self.delete_record(&record.zone_id, &record.id).await {
                    Ok(()) => {
                        challenge_records.swap_remove(index);
                    }
                    Err(error) => {
                        first_error.get_or_insert(error);
                        index += 1;
                    }
                }
            }
            if let Some(error) = first_error {
                return Err(error);
            }
            records.remove(&fqdn);
            info!(%fqdn, "DNS-01 TXT cleaned (cloudflare)");
            Ok(())
        })
    }
}

/// Generic HTTP webhook DNS-01 provider.
///
/// POSTs JSON `{action, domain, fqdn, token?}` to `url`. Optional bearer auth.
/// Staging-safe: requires an explicit URL (no default endpoint).
pub struct WebhookDnsProvider {
    url: String,
    bearer: String,
    http: Arc<dyn DnsHttpTransport>,
    /// Tokens presented by this provider per challenge FQDN so cleanup can
    /// pass the exact token(s) back to the webhook.
    tokens: tokio::sync::Mutex<HashMap<String, Vec<String>>>,
}

impl WebhookDnsProvider {
    /// Live provider with Hyper transport.
    pub fn new(url: String, bearer: String) -> Result<Self, String> {
        Self::new_with_ca(url, bearer, None)
    }

    /// Live provider using an exclusive explicit CA bundle when configured.
    pub fn new_with_ca(
        url: String,
        bearer: String,
        ca_bundle: Option<&str>,
    ) -> Result<Self, String> {
        super::http_client::require_https(&url)?;
        Ok(Self {
            url,
            bearer,
            http: Arc::new(HyperDnsTransport::try_new_with_ca(ca_bundle)?),
            tokens: tokio::sync::Mutex::default(),
        })
    }

    /// Test/injectable constructor.
    pub fn with_transport(
        url: impl Into<String>,
        bearer: impl Into<String>,
        http: Arc<dyn DnsHttpTransport>,
    ) -> Self {
        Self {
            url: url.into(),
            bearer: bearer.into(),
            http,
            tokens: tokio::sync::Mutex::default(),
        }
    }

    fn headers(&self) -> Vec<(String, String)> {
        let mut h = vec![("Content-Type".into(), "application/json".into())];
        if !self.bearer.is_empty() {
            h.push(("Authorization".into(), format!("Bearer {}", self.bearer)));
        }
        h
    }

    async fn post_action(
        &self,
        action: &str,
        domain: &str,
        token: Option<&str>,
    ) -> Result<(), String> {
        if self.url.trim().is_empty() {
            return Err("webhook dns provider: missing url (set acme.dns_webhook_url)".into());
        }
        let fqdn = challenge_fqdn(domain);
        let mut body = json!({
            "action": action,
            "domain": domain.trim_end_matches('.'),
            "fqdn": fqdn,
        });
        if let Some(t) = token {
            body["token"] = Value::String(t.to_string());
        }
        let (status, resp) = self
            .http
            .send(
                Method::POST,
                &self.url,
                self.headers(),
                Some(body.to_string()),
            )
            .await?;
        if !(200..300).contains(&status) && status != StatusCode::NO_CONTENT.as_u16() {
            return Err(format!(
                "webhook dns {action} HTTP {status}: {}",
                truncate(&resp, 200)
            ));
        }
        info!(%action, %fqdn, "DNS-01 webhook call ok");
        Ok(())
    }
}

impl DnsProvider for WebhookDnsProvider {
    fn present<'a>(
        &'a self,
        domain: &'a str,
        token: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let fqdn = challenge_fqdn(domain);
            let mut tokens = self.tokens.lock().await;
            let list = tokens.entry(fqdn).or_default();
            if list.iter().any(|existing| existing == token) {
                return Ok(());
            }
            self.post_action("present", domain, Some(token)).await?;
            list.push(token.to_owned());
            Ok(())
        })
    }

    fn cleanup<'a>(
        &'a self,
        domain: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let fqdn = challenge_fqdn(domain);
            let mut tokens = self.tokens.lock().await;
            let Some(list) = tokens.get_mut(&fqdn) else {
                return self.post_action("cleanup", domain, None).await;
            };
            let mut first_error = None;
            let mut idx = 0;
            while idx < list.len() {
                let tok = list[idx].clone();
                match self.post_action("cleanup", domain, Some(&tok)).await {
                    Ok(()) => {
                        list.swap_remove(idx);
                    }
                    Err(e) => {
                        first_error.get_or_insert(e);
                        idx += 1;
                    }
                }
            }
            if let Some(err) = first_error {
                return Err(err);
            }
            tokens.remove(&fqdn);
            Ok(())
        })
    }
}

fn truncate(s: &str, max: usize) -> String {
    let t = s.replace('\n', " ");
    if t.chars().count() <= max {
        t
    } else {
        let prefix: String = t.chars().take(max).collect();
        format!("{prefix}…")
    }
}

/// Minimal URL-encoding for query values (unreserved + alnum pass through).
fn urlencoding_lite(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct MockHttp {
        /// Recorded method+url+body triples.
        log: Mutex<Vec<(String, String, Option<String>)>>,
        /// Scripted responses keyed by substring of URL (first match).
        script: Mutex<Vec<(String, u16, String)>>,
    }

    impl MockHttp {
        fn new(script: Vec<(String, u16, String)>) -> Arc<Self> {
            Arc::new(Self {
                log: Mutex::new(Vec::new()),
                script: Mutex::new(script),
            })
        }
    }

    impl DnsHttpTransport for MockHttp {
        fn send<'a>(
            &'a self,
            method: Method,
            url: &'a str,
            _headers: Vec<(String, String)>,
            body: Option<String>,
        ) -> Pin<Box<dyn Future<Output = DnsHttpResult> + Send + 'a>> {
            Box::pin(async move {
                self.log.lock().unwrap().push((
                    method.as_str().to_string(),
                    url.to_string(),
                    body.clone(),
                ));
                let mut script = self.script.lock().unwrap();
                if let Some(i) = script.iter().position(|(pat, _, _)| url.contains(pat)) {
                    let (_pat, status, resp) = script.remove(i);
                    return Ok((status, resp));
                }
                Err(format!("mock: no scripted response for {url}"))
            })
        }
    }

    #[tokio::test]
    async fn cloudflare_present_looks_up_zone_creates_txt() {
        let http = MockHttp::new(vec![
            (
                "zones?name=www.example.com".into(),
                200,
                r#"{"success":true,"result":[]}"#.into(),
            ),
            (
                "zones?name=example.com".into(),
                200,
                r#"{"success":true,"result":[{"id":"zone-1"}]}"#.into(),
            ),
            (
                "/zones/zone-1/dns_records".into(),
                200,
                r#"{"success":true,"result":{"id":"rec-1"}}"#.into(),
            ),
        ]);
        let p = CloudflareDnsProvider::with_transport(
            "tok".into(),
            None,
            "https://cf.test/client/v4",
            http.clone(),
        );
        p.present("www.example.com", "challenge-token")
            .await
            .unwrap();
        let log = http.log.lock().unwrap();
        assert!(log
            .iter()
            .any(|(m, u, _)| m == "GET" && u.contains("zones?name=example.com")));
        assert!(log.iter().any(|(m, u, b)| {
            m == "POST"
                && u.ends_with("/zones/zone-1/dns_records")
                && b.as_ref().is_some_and(|s| s.contains("challenge-token"))
        }));
    }

    type ZoneRecords = HashMap<String, (String, String)>;

    struct MockCloudflareZone {
        records: Mutex<ZoneRecords>,
    }

    impl DnsHttpTransport for MockCloudflareZone {
        fn send<'a>(
            &'a self,
            method: Method,
            url: &'a str,
            _headers: Vec<(String, String)>,
            body: Option<String>,
        ) -> Pin<Box<dyn Future<Output = DnsHttpResult> + Send + 'a>> {
            Box::pin(async move {
                const RECORDS_PATH: &str = "/zones/zone-1/dns_records";
                let mut records = self.records.lock().unwrap();
                if method == Method::POST && url.ends_with(RECORDS_PATH) {
                    let body: Value = serde_json::from_str(&body.unwrap()).unwrap();
                    assert_eq!(body["type"], "TXT");
                    let name = body["name"].as_str().unwrap();
                    let content = body["content"].as_str().unwrap();
                    let id = format!("record-{content}");
                    assert!(records
                        .insert(id.clone(), (name.to_owned(), content.to_owned()))
                        .is_none());
                    return Ok((
                        200,
                        json!({"success": true, "result": {"id": id}}).to_string(),
                    ));
                }
                if let Some((_, id)) = url.rsplit_once("/zones/zone-1/dns_records/") {
                    assert_eq!(method, Method::DELETE);
                    assert!(records.remove(id).is_some());
                    return Ok((
                        200,
                        json!({"success": true, "result": {"id": id}}).to_string(),
                    ));
                }
                Err(format!("unexpected Cloudflare request: {method} {url}"))
            })
        }
    }

    #[tokio::test]
    async fn cloudflare_keeps_apex_and_wildcard_txt_until_owned_cleanup() {
        let fqdn = "_acme-challenge.example.com";
        let foreign = (
            "foreign-id".to_owned(),
            (fqdn.to_owned(), "foreign".to_owned()),
        );
        let http = Arc::new(MockCloudflareZone {
            records: Mutex::new(HashMap::from([foreign.clone()])),
        });
        let provider = CloudflareDnsProvider::with_transport(
            "tok".into(),
            Some("zone-1".into()),
            "https://cf.test/client/v4",
            http.clone(),
        );

        provider.present("example.com", "apex").await.unwrap();
        provider.present("*.example.com", "wildcard").await.unwrap();
        provider.present("*.example.com", "wildcard").await.unwrap();

        assert_eq!(
            *http.records.lock().unwrap(),
            HashMap::from([
                foreign.clone(),
                ("record-apex".into(), (fqdn.into(), "apex".into())),
                ("record-wildcard".into(), (fqdn.into(), "wildcard".into())),
            ]),
        );

        provider.cleanup("*.example.com").await.unwrap();
        provider.cleanup("example.com").await.unwrap();
        assert_eq!(*http.records.lock().unwrap(), HashMap::from([foreign]));
    }

    #[tokio::test]
    async fn cloudflare_present_fail_closed_without_token() {
        let http = MockHttp::new(vec![]);
        let p = CloudflareDnsProvider::with_transport(
            String::new(),
            None,
            "https://cf.test/client/v4",
            http,
        );
        let err = p.present("example.com", "t").await.unwrap_err();
        assert!(err.contains("missing api token"));
    }

    #[tokio::test]
    async fn webhook_present_and_cleanup_pass_token() {
        let http = MockHttp::new(vec![
            ("hooks.example".into(), 204, String::new()),
            ("hooks.example".into(), 204, String::new()),
        ]);
        let p =
            WebhookDnsProvider::with_transport("https://hooks.example/dns", "secret", http.clone());
        p.present("example.com", "tok").await.unwrap();
        p.cleanup("example.com").await.unwrap();
        let log = http.log.lock().unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].0, "POST");
        let present_body = log[0].2.as_ref().unwrap();
        assert!(present_body.contains("\"action\":\"present\""));
        assert!(present_body.contains("\"token\":\"tok\""));
        assert!(present_body.contains("_acme-challenge.example.com"));
        let cleanup_body = log[1].2.as_ref().unwrap();
        assert!(cleanup_body.contains("\"action\":\"cleanup\""));
        assert!(cleanup_body.contains("\"token\":\"tok\""));
    }

    #[test]
    fn truncate_handles_multibyte_utf8() {
        let s = "äöü🚀hello";
        let out = truncate(s, 4);
        assert_eq!(out, "äöü🚀…");
        assert_eq!(truncate("short", 10), "short");
    }

    #[tokio::test]
    async fn webhook_requires_url() {
        let http = MockHttp::new(vec![]);
        let p = WebhookDnsProvider::with_transport("", "", http);
        let err = p.present("example.com", "t").await.unwrap_err();
        assert!(err.contains("missing url"));
    }

    #[test]
    fn challenge_fqdn_strips_trailing_dot() {
        assert_eq!(
            challenge_fqdn("example.com."),
            "_acme-challenge.example.com"
        );
    }

    #[test]
    fn challenge_fqdn_strips_wildcard_prefix() {
        assert_eq!(
            challenge_fqdn("*.example.com"),
            "_acme-challenge.example.com"
        );
        assert_eq!(
            challenge_fqdn("*.example.com."),
            "_acme-challenge.example.com"
        );
    }

    #[tokio::test]
    async fn file_provider_keeps_apex_and_wildcard_txt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("challenge.txt");
        let provider = FileDnsProvider::new(path.clone());

        provider.present("example.com", "apex").await.unwrap();
        provider.present("*.example.com", "wildcard").await.unwrap();
        provider.present("*.example.com", "wildcard").await.unwrap();

        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains("_acme-challenge.example.com. IN TXT \"apex\""));
        assert!(body.contains("_acme-challenge.example.com. IN TXT \"wildcard\""));
        assert_eq!(body.lines().filter(|l| !l.trim().is_empty()).count(), 2);

        provider.cleanup("*.example.com").await.unwrap();
        assert!(!path.exists());
    }
}
