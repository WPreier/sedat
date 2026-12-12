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
//! ACME DNS-01 certificate management via `instant-acme`.

mod ari;
mod ari_fetch;
mod dns;
mod http_client;
mod renew;

pub use ari::{
    certificate_id_from_pem, directory_renewal_info_url, fallback_renew_at, not_after_from_pem,
    parse_renewal_info_json, parse_retry_after, pick_renewal_instant, schedule_renewal,
    sleep_until, AriInfo, AriWindow, RenewSchedule,
};
pub use ari_fetch::{
    fetch_ari_for_cert, fetch_ari_for_cert_with_ca, fetch_renewal_info_base,
    fetch_renewal_info_base_with_ca,
};
pub use http_client::acme_http_client;

pub use dns::{
    challenge_fqdn, resolve_secret, CloudflareDnsProvider, DnsHttpTransport, DnsProvider,
    FileDnsProvider, HyperDnsTransport, WebhookDnsProvider, CLOUDFLARE_TOKEN_ENV,
    WEBHOOK_BEARER_ENV,
};
pub use renew::{AcmeManager, AcmeStatus};

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use tracing::info;

use crate::config::AcmeConfig;

static ACME_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Let's Encrypt staging directory.
pub const LETSENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
/// Let's Encrypt production directory.
pub const LETSENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
/// Pebble default directory (local).
pub const PEBBLE_DIRECTORY: &str = "https://localhost:14000/dir";

/// Resolve ACME directory URL from config value.
pub fn directory_url(name_or_url: &str) -> String {
    match name_or_url {
        "staging" => LETSENCRYPT_STAGING.to_string(),
        "production" => LETSENCRYPT_PRODUCTION.to_string(),
        "pebble" => PEBBLE_DIRECTORY.to_string(),
        other => other.to_string(),
    }
}

/// Paths used for ACME persistence under `state_dir`.
#[derive(Debug, Clone)]
pub struct AcmePaths {
    /// State directory.
    pub state_dir: PathBuf,
    /// Account JSON.
    pub account_path: PathBuf,
    /// Certificate PEM.
    pub cert_path: PathBuf,
    /// Private key PEM.
    pub key_path: PathBuf,
}

impl AcmePaths {
    /// Build under `state_dir`.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        let state_dir = state_dir.into();
        Self {
            account_path: state_dir.join("acme_account.json"),
            cert_path: state_dir.join("cert.pem"),
            key_path: state_dir.join("key.pem"),
            state_dir,
        }
    }

    /// Ensure state directory exists.
    pub fn ensure(&self) -> io::Result<()> {
        fs::create_dir_all(&self.state_dir)
    }
}

/// Build a DNS provider from config.
///
/// Default / unknown → `file` (staging-safe). API providers fail closed at call
/// time if secrets/URLs are missing; construction errors map to a file provider
/// only when the feature cannot even build an HTTP client (logged).
pub fn dns_from_config(cfg: &AcmeConfig) -> Box<dyn DnsProvider> {
    match cfg.dns_provider.as_str() {
        "cloudflare" => {
            let token = resolve_secret(CLOUDFLARE_TOKEN_ENV, cfg.cloudflare_api_token.as_deref());
            let zone = cfg
                .cloudflare_zone_id
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            match CloudflareDnsProvider::new(token, zone) {
                Ok(p) => Box::new(p),
                Err(e) => {
                    tracing::error!(error = %e, "cloudflare DNS provider init failed; refusing silent fallback");
                    // Fail closed: empty-token cloudflare still constructed without HTTP? new() only fails on TLS client.
                    // Return a cloudflare provider that will error on present (token may be set).
                    Box::new(CloudflareDnsProvider::with_transport(
                        resolve_secret(CLOUDFLARE_TOKEN_ENV, cfg.cloudflare_api_token.as_deref()),
                        cfg.cloudflare_zone_id
                            .clone()
                            .filter(|s| !s.trim().is_empty()),
                        "https://api.cloudflare.com/client/v4",
                        std::sync::Arc::new(FailingTransport(e)),
                    ))
                }
            }
        }
        "webhook" => {
            let bearer = resolve_secret(WEBHOOK_BEARER_ENV, cfg.dns_webhook_bearer.as_deref());
            match WebhookDnsProvider::new_with_ca(
                cfg.dns_webhook_url.clone(),
                bearer,
                cfg.dns_ca_bundle.as_deref(),
            ) {
                Ok(p) => Box::new(p),
                Err(e) => Box::new(WebhookDnsProvider::with_transport(
                    cfg.dns_webhook_url.clone(),
                    resolve_secret(WEBHOOK_BEARER_ENV, cfg.dns_webhook_bearer.as_deref()),
                    std::sync::Arc::new(FailingTransport(e)),
                )),
            }
        }
        _ => Box::new(FileDnsProvider::new(PathBuf::from(&cfg.dns_file))),
    }
}

/// Transport that always errors (used when Hyper client cannot be built).
struct FailingTransport(String);

impl DnsHttpTransport for FailingTransport {
    fn send<'a>(
        &'a self,
        _method: http::Method,
        _url: &'a str,
        _headers: Vec<(String, String)>,
        _body: Option<String>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = dns::DnsHttpResult> + Send + 'a>> {
        let msg = self.0.clone();
        Box::pin(async move { Err(format!("dns http client unavailable: {msg}")) })
    }
}

/// Check whether cert/key already exist on disk.
pub fn load_existing_cert(paths: &AcmePaths) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    match (paths.cert_path.exists(), paths.key_path.exists()) {
        (false, false) => Ok(None),
        (true, false) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "TLS private key file does not exist: {}. Certificate {} is present, so SeDat will not replace the pair. SeDat did not start.",
                paths.key_path.display(),
                paths.cert_path.display()
            ),
        )),
        (false, true) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "TLS certificate file does not exist: {}. Private key {} is present, so SeDat will not replace the pair. SeDat did not start.",
                paths.cert_path.display(),
                paths.key_path.display()
            ),
        )),
        (true, true) => {
            let cert = crate::tls::read_pem_file(&paths.cert_path, "TLS certificate file")?;
            let key = crate::tls::read_pem_file(&paths.key_path, "TLS private key file")?;
            info!(cert = %paths.cert_path.display(), "loaded existing ACME/static cert");
            Ok(Some((cert, key)))
        }
    }
}

/// Atomically write a file via a unique sibling temp file, with optional `0o600` mode at creation.
pub(crate) fn write_atomic_file(
    path: &Path,
    data: &[u8],
    secret_mode: bool,
    label: &str,
) -> io::Result<()> {
    let seq = ACME_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let mut name = path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_else(|| "acme.tmp".into());
    name.push(format!(".{pid}.{seq}.tmp"));
    let tmp = path.with_file_name(name);

    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(if secret_mode { 0o600 } else { 0o644 });
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(io::Error::new(
            e.kind(),
            format!("cannot write {label} {}: {e}", tmp.display()),
        ));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(io::Error::new(
            e.kind(),
            format!("cannot install {label} {}: {e}", path.display()),
        ));
    }
    Ok(())
}

/// Atomically write a secret file (e.g. `acme_account.json`) with mode `0o600` at creation.
pub(crate) fn write_atomic_secret(path: &Path, data: &[u8]) -> io::Result<()> {
    write_atomic_file(path, data, true, "ACME secret file")
}

/// Persist cert material atomically; private key is created `0o600` from inception.
pub fn persist_cert(paths: &AcmePaths, cert_pem: &[u8], key_pem: &[u8]) -> io::Result<()> {
    paths.ensure()?;
    write_atomic_file(&paths.key_path, key_pem, true, "TLS private key")?;
    write_atomic_file(&paths.cert_path, cert_pem, false, "TLS certificate")?;
    Ok(())
}

/// Write challenge token for file-based DNS providers / operators.
pub fn write_dns_challenge_file(path: &Path, domain: &str, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "cannot create DNS challenge directory {}: {e}",
                        parent.display()
                    ),
                )
            })?;
        }
    }
    let body = format!("_acme-challenge.{domain}. IN TXT \"{content}\"\n");
    fs::write(path, body).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("cannot write DNS challenge file {}: {e}", path.display()),
        )
    })
}
