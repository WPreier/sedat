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
//! rustls TLS termination with cert hot-swap.

use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

// The provider and its KEX policy are immutable for this process.
static INSTALL_CRYPTO: OnceLock<Result<bool, String>> = OnceLock::new();

fn crypto_provider(require_pq_kex: bool) -> Result<rustls::crypto::CryptoProvider, String> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if require_pq_kex {
        // Explicit interoperable hybrid group; no classical-only group or TLS 1.2 suite.
        // This is a key-exchange policy, not a certificate authentication policy.
        provider.kx_groups = rustls::crypto::aws_lc_rs::ALL_KX_GROUPS
            .iter()
            .copied()
            .filter(|group| group.name() == rustls::NamedGroup::X25519MLKEM768)
            .collect();
        provider
            .cipher_suites
            .retain(|suite| matches!(suite, rustls::SupportedCipherSuite::Tls13(_)));
        if provider.kx_groups.is_empty() || provider.cipher_suites.is_empty() {
            return Err("required hybrid KEX or TLS 1.3 cipher suite unavailable".into());
        }
    }
    Ok(provider)
}

fn install_crypto_provider(require_pq_kex: bool) -> Result<bool, String> {
    crypto_provider(require_pq_kex)?
        .install_default()
        .map_err(|_| "a different process-wide TLS provider was installed first".to_string())?;
    Ok(require_pq_kex)
}

/// Configure the provider before any TLS work. Conflicts fail closed.
pub fn configure_crypto_provider(require_pq_kex: bool) -> io::Result<()> {
    match INSTALL_CRYPTO.get_or_init(|| install_crypto_provider(require_pq_kex)) {
        Ok(actual) if *actual == require_pq_kex => Ok(()),
        Ok(_) => Err(io::Error::other(
            "TLS key-exchange policy requires a process restart",
        )),
        Err(error) => Err(io::Error::other(error.clone())),
    }
}

/// Report the process's installed KEX policy, if initialized.
#[must_use]
pub fn configured_pq_kex() -> Option<bool> {
    INSTALL_CRYPTO.get().and_then(|r| r.as_ref().ok()).copied()
}

/// Ensure the provider exists for library users; never overwrite a configured policy.
pub fn ensure_crypto_provider() {
    if let Err(error) = INSTALL_CRYPTO.get_or_init(|| install_crypto_provider(false)) {
        panic!("TLS provider initialization failed: {error}");
    }
}

/// Capability only: does the installed provider include the exact hybrid group?
#[must_use]
pub fn offers_hybrid_pq_kx() -> bool {
    ensure_crypto_provider();
    rustls::crypto::CryptoProvider::get_default().is_some_and(|p| {
        p.kx_groups
            .iter()
            .any(|g| g.name() == rustls::NamedGroup::X25519MLKEM768)
    })
}

use crate::config::SedatConfig;
use crate::limits::ConnectionGuard;
use crate::proxy::{
    accept_with_inbound_proxy_placement, apply_inbound_after_tls, handle_request, PrefixedIo,
    ProxyState,
};

use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};

/// Hot-swappable TLS acceptor. One snapshot is shared by TCP and QUIC.
#[derive(Clone)]
pub struct TlsState {
    config: watch::Sender<Arc<ServerConfig>>,
}

impl TlsState {
    /// Build from rustls ServerConfig.
    pub fn new(server: ServerConfig) -> Self {
        let (config, _) = watch::channel(Arc::new(server));
        Self { config }
    }

    /// Replace the TLS snapshot and notify all connection handlers.
    pub fn swap(&self, server: ServerConfig) {
        let _ = self.config.send_replace(Arc::new(server));
    }

    /// Current TLS snapshot.
    pub fn snapshot(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.config.borrow())
    }

    /// Watch for certificate or security configuration changes.
    pub fn subscribe(&self) -> watch::Receiver<Arc<ServerConfig>> {
        self.config.subscribe()
    }

    /// Current acceptor snapshot.
    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.snapshot())
    }
}

/// Bundled bootstrap name. Written into `state_dir` when no leaf is present.
pub const BUNDLED_TLS_HOST: &str = "sedat.ppc.at";

const BUNDLED_CERT_PEM: &str = include_str!("../../assets/tls/sedat.ppc.at.crt");
const BUNDLED_KEY_PEM: &str = include_str!("../../assets/tls/sedat.ppc.at.key");

/// PEM bytes of the shipped self-signed certificate for [`BUNDLED_TLS_HOST`].
#[must_use]
pub fn bundled_certificate_pem() -> &'static [u8] {
    BUNDLED_CERT_PEM.as_bytes()
}

/// PEM bytes of the shipped private key for [`BUNDLED_TLS_HOST`].
#[must_use]
pub fn bundled_private_key_pem() -> &'static [u8] {
    BUNDLED_KEY_PEM.as_bytes()
}

/// Read a PEM file. `NotFound` names the path and the setting that pointed at it.
pub fn read_pem_file(path: &Path, what: &str) -> io::Result<Vec<u8>> {
    match fs::read(path) {
        Ok(bytes) if bytes.is_empty() => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{what} is empty: {}", path.display()),
        )),
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(io::Error::new(
            error.kind(),
            format!(
                "{what} does not exist: {}. SeDat did not start.",
                path.display()
            ),
        )),
        Err(error) => Err(io::Error::new(
            error.kind(),
            format!("cannot read {what} {}: {error}", path.display()),
        )),
    }
}

/// Load PEM cert + key into a rustls ServerConfig (TLS 1.2/1.3, ALPN h2/http1.1).
pub fn load_server_config(cert_path: &Path, key_path: &Path) -> io::Result<ServerConfig> {
    let cert_pem = read_pem_file(cert_path, "TLS certificate file")?;
    let key_pem = read_pem_file(key_path, "TLS private key file")?;
    server_config_from_pem(&cert_pem, &key_pem).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "TLS certificate {} or private key {} is not a usable PEM pair: {error}",
                cert_path.display(),
                key_path.display()
            ),
        )
    })
}

/// Parse one or more certificates from PEM bytes (`rustls-pki-types` PemObject).
pub fn certs_from_pem(pem: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let certs: Result<Vec<_>, _> = CertificateDer::pem_slice_iter(pem).collect();
    let certs = certs.map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no certificates",
        ));
    }
    Ok(certs)
}

/// Parse the first private key from PEM bytes (`rustls-pki-types` PemObject).
pub fn private_key_from_pem(pem: &[u8]) -> io::Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Build ServerConfig from PEM bytes.
pub fn server_config_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> io::Result<ServerConfig> {
    let certs = certs_from_pem(cert_pem)?;
    let key = private_key_from_pem(key_pem)?;
    build_server_config(certs, key)
}

fn build_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> io::Result<ServerConfig> {
    ensure_crypto_provider();
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Generate a self-signed cert for local tests (rcgen).
pub fn generate_self_signed(host: &str) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let cert =
        rcgen::generate_simple_self_signed(vec![host.to_string()]).map_err(io::Error::other)?;
    let cert_pem = cert.cert.pem().into_bytes();
    let key_pem = cert.key_pair.serialize_pem().into_bytes();
    Ok((cert_pem, key_pem))
}

/// HTTPS accept loop with HTTP/1.1 and HTTP/2 (via ALPN).
pub async fn serve_https(
    listener: TcpListener,
    state: ProxyState,
    tls: TlsState,
) -> io::Result<()> {
    info!(addr = %listener.local_addr()?, "HTTPS listener ready");
    loop {
        let (stream, peer) = listener.accept().await?;
        let state = state.clone();
        let tls = tls.clone();
        let Some(_slot) = ConnectionGuard::acquire(state.limiter.clone()) else {
            warn!(%peer, "connection limit reached");
            continue;
        };
        tokio::spawn(async move {
            let _slot = _slot;
            let cfg = state.config.load();
            let pp = cfg.proxy_protocol.clone();
            let accepted = match accept_with_inbound_proxy_placement(
                stream,
                peer,
                pp.inbound_enabled,
                &pp.inbound_allowlist,
                &pp.inbound_placement,
            )
            .await
            {
                Ok(Ok(v)) => v,
                Ok(Err(reason)) => {
                    warn!(
                        %peer,
                        reason = reason.as_str(),
                        "rejected inbound PROXY on HTTPS (plaintext stage)"
                    );
                    state
                        .audit
                        .emit_proxy_reject(&peer.to_string(), reason.as_str(), "plaintext");
                    return;
                }
                Err(e) => {
                    tracing::debug!(error = %e, %peer, "inbound PROXY probe failed");
                    return;
                }
            };
            let (stream, client_before_tls) = accepted;
            let idle = state.limiter.request_timeout();
            let mut rotation = tls.subscribe();
            let acceptor = TlsAcceptor::from(Arc::clone(&rotation.borrow_and_update()));
            let connection = async move {
                let mut tls_stream = match tokio::time::timeout(idle, acceptor.accept(stream)).await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::debug!(error = %e, %peer, "TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%peer, "TLS handshake timed out");
                        return;
                    }
                };
                // PP2-over-TLS: parse PROXY on the decrypted stream after handshake.
                let after = match apply_inbound_after_tls(
                    &mut tls_stream,
                    peer,
                    pp.inbound_enabled,
                    &pp.inbound_allowlist,
                    &pp.inbound_placement,
                )
                .await
                {
                    Ok(Ok(v)) => v,
                    Ok(Err(reason)) => {
                        warn!(
                            %peer,
                            reason = reason.as_str(),
                            "rejected inbound PROXY after TLS"
                        );
                        state.audit.emit_proxy_reject(
                            &peer.to_string(),
                            reason.as_str(),
                            "after_tls",
                        );
                        return;
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, %peer, "post-TLS PROXY probe failed");
                        return;
                    }
                };
                // after_tls: trust post-handshake PROXY rewrite; otherwise keep pre-TLS client.
                let client = if pp.inbound_placement == "after_tls" && pp.inbound_enabled {
                    after.0
                } else {
                    client_before_tls
                };
                let leftover = after.1;
                let (_, server_conn) = tls_stream.get_ref();
                let sni = server_conn.server_name().map(|s| s.to_string());
                let alpn = server_conn
                    .alpn_protocol()
                    .map(|p| String::from_utf8_lossy(p).into_owned());
                let io = TokioIo::new(PrefixedIo::new(tls_stream, leftover));
                let svc = service_fn(move |req| {
                    let state = state.clone();
                    let sni = sni.clone();
                    async move { handle_request(req, client, state, sni).await }
                });
                let serve = async {
                    if alpn.as_deref() == Some("h2") {
                        http2::Builder::new(TokioExecutor::new())
                            .serve_connection(io, svc)
                            .await
                            .map_err(io::Error::other)
                    } else {
                        http1::Builder::new()
                            .serve_connection(io, svc)
                            .await
                            .map_err(io::Error::other)
                    }
                };
                match tokio::time::timeout(idle, serve).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => tracing::debug!(error = %e, %peer, "HTTPS connection closed"),
                    Err(_) => tracing::debug!(%peer, "HTTPS connection idle/request timeout"),
                }
            };
            tokio::select! {
                biased;
                _ = rotation.changed() => {
                    tracing::debug!(%peer, "TLS snapshot changed; closing connection");
                }
                _ = connection => {}
            }
        });
    }
}

/// Optional HTTP→HTTPS redirect listener.
pub async fn serve_redirect(listener: TcpListener, https_port: u16) -> io::Result<()> {
    use http_body_util::Full;
    use hyper::Response;
    use hyper::StatusCode;

    info!(addr = %listener.local_addr()?, "HTTP redirect listener ready");
    loop {
        let (stream, peer) = listener.accept().await?;
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(
                move |req: hyper::Request<hyper::body::Incoming>| async move {
                    let host = req
                        .headers()
                        .get(hyper::header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("localhost");
                    let host_only = host.split(':').next().unwrap_or(host);
                    let path = req
                        .uri()
                        .path_and_query()
                        .map(|p| p.as_str())
                        .unwrap_or("/");
                    let loc = format!("https://{host_only}:{https_port}{path}");
                    let resp = Response::builder()
                        .status(StatusCode::PERMANENT_REDIRECT)
                        .header(hyper::header::LOCATION, loc)
                        .body(Full::new(Bytes::from_static(b"")))
                        .unwrap();
                    Ok::<_, Infallible>(resp)
                },
            );
            let _ = http1::Builder::new().serve_connection(io, svc).await;
            let _ = peer;
        });
    }
}

use bytes::Bytes;
use std::convert::Infallible;

/// Resolve TLS material from config (static files or self-signed fallback for tests).
pub fn resolve_tls_config(cfg: &SedatConfig) -> io::Result<Option<TlsState>> {
    if !cfg.tls.enabled && !cfg.acme.enabled {
        return Ok(None);
    }
    if let (Some(cert), Some(key)) = (&cfg.tls.cert_path, &cfg.tls.key_path) {
        let sc = load_server_config(Path::new(cert), Path::new(key))?;
        return Ok(Some(TlsState::new(sc)));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn missing_certificate_names_the_path() {
        let err = load_server_config(
            Path::new("/no/such/sedat-cert.pem"),
            Path::new("/no/such/sedat-key.pem"),
        )
        .expect_err("missing cert");
        let message = err.to_string();
        assert!(
            message.contains("TLS certificate file does not exist"),
            "{message}"
        );
        assert!(message.contains("/no/such/sedat-cert.pem"), "{message}");
        assert!(message.contains("SeDat did not start"), "{message}");
    }

    #[test]
    fn bundled_sedat_ppc_at_pem_loads() {
        let cfg = server_config_from_pem(bundled_certificate_pem(), bundled_private_key_pem())
            .expect("bundled pair");
        assert!(!cfg.alpn_protocols.is_empty());
    }

    #[test]
    fn self_signed_loads() {
        let (cert, key) = generate_self_signed("localhost").unwrap();
        let cfg = server_config_from_pem(&cert, &key).unwrap();
        assert!(!cfg.alpn_protocols.is_empty());
    }

    #[test]
    fn tls_rotation_notifies_subscribers() {
        let (cert, key) = generate_self_signed("localhost").unwrap();
        let state = TlsState::new(server_config_from_pem(&cert, &key).unwrap());
        let mut subscriber = state.subscribe();
        let old = Arc::clone(&subscriber.borrow_and_update());
        let (cert, key) = generate_self_signed("localhost").unwrap();
        state.swap(server_config_from_pem(&cert, &key).unwrap());
        assert!(subscriber.has_changed().unwrap());
        assert!(!Arc::ptr_eq(&old, &state.snapshot()));
    }

    #[test]
    fn required_pq_kex_filters_classical_groups_and_tls12_suites() {
        let p = crypto_provider(true).unwrap();
        assert_eq!(p.kx_groups.len(), 1);
        assert_eq!(p.kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
        assert!(!p.cipher_suites.is_empty());
        assert!(p
            .cipher_suites
            .iter()
            .all(|s| matches!(s, rustls::SupportedCipherSuite::Tls13(_))));
    }

    #[test]
    fn aws_lc_rs_offers_hybrid_pq_kx() {
        assert!(
            offers_hybrid_pq_kx(),
            "aws-lc-rs default provider must include X25519MLKEM768"
        );
    }
}
