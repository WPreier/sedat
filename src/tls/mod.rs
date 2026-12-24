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

use std::convert::Infallible;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

use crate::config::SedatConfig;
use crate::limits::ConnectionGuard;
use crate::proxy::{
    accept_with_inbound_proxy_placement, apply_inbound_after_tls, handle_request_with_tls,
    hostname_only, maybe_passthrough, PassthroughAction, PrefixedIo, ProxyState,
};

// The server KEX policy is immutable for this process once configured.
// The process-wide default provider always keeps standard aws-lc-rs so outbound
// ACME and HTTPS upstream clients remain interoperable even when `require_pq_kex = true`.
static REQUIRE_PQ_KEX: OnceLock<Result<bool, String>> = OnceLock::new();
static DEFAULT_PROVIDER_INIT: OnceLock<()> = OnceLock::new();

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

fn ensure_default_provider_installed() {
    DEFAULT_PROVIDER_INIT.get_or_init(|| {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        }
    });
}

fn init_kex_policy(require_pq_kex: bool) -> Result<bool, String> {
    ensure_default_provider_installed();
    // Validate the requested provider can be constructed.
    let _ = crypto_provider(require_pq_kex)?;
    Ok(require_pq_kex)
}

/// Configure the inbound TLS KEX policy before any TLS work. Conflicts fail closed.
pub fn configure_crypto_provider(require_pq_kex: bool) -> io::Result<()> {
    match REQUIRE_PQ_KEX.get_or_init(|| init_kex_policy(require_pq_kex)) {
        Ok(actual) if *actual == require_pq_kex => Ok(()),
        Ok(_) => Err(io::Error::other(
            "TLS key-exchange policy requires a process restart",
        )),
        Err(error) => Err(io::Error::other(error.clone())),
    }
}

/// Report the process's configured KEX policy, if initialized.
#[must_use]
pub fn configured_pq_kex() -> Option<bool> {
    REQUIRE_PQ_KEX.get().and_then(|r| r.as_ref().ok()).copied()
}

/// Ensure a default provider exists for library/client users without locking server KEX policy.
pub fn ensure_crypto_provider() {
    ensure_default_provider_installed();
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

    /// Replace the TLS snapshot and notify subscribers.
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

/// Generate a fresh identity for an empty state directory.
pub const BOOTSTRAP_HOST: &str = "sedat.ppc.at";

/// Only the public certificate is retained to detect legacy installations.
const RETIRED_CERT: &[u8] = include_bytes!("../../assets/tls/sedat.ppc.at.crt");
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

/// Load PEM cert + key into a rustls ServerConfig (TLS 1.2/1.3 or TLS 1.3-only PQ, ALPN h2/http1.1).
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
    if certs.first() == certs_from_pem(RETIRED_CERT)?.first() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "retired shared bootstrap certificate: provision a new certificate and private key before starting SeDat",
        ));
    }
    let key = private_key_from_pem(key_pem)?;
    build_server_config(certs, key)
}

fn build_server_config(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> io::Result<ServerConfig> {
    ensure_crypto_provider();
    let require_pq = configured_pq_kex().unwrap_or(false);
    let provider = Arc::new(crypto_provider(require_pq).map_err(io::Error::other)?);
    let builder = ServerConfig::builder_with_provider(provider);
    let builder = if require_pq {
        builder.with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        builder.with_safe_default_protocol_versions()
    }
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut cfg = builder
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(cfg)
}

/// Generate a self-signed cert for bootstrap or local tests.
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
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "HTTPS accept error; backing off briefly");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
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
            let idle = state.limiter.idle_timeout().max(Duration::from_secs(1));
            let accepted = match tokio::time::timeout(
                idle,
                accept_with_inbound_proxy_placement(
                    stream,
                    peer,
                    pp.inbound_enabled,
                    &pp.inbound_allowlist,
                    &pp.inbound_placement,
                ),
            )
            .await
            {
                Ok(Ok(Ok(v))) => v,
                Ok(Ok(Err(reason))) => {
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
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, %peer, "inbound PROXY probe failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer, "inbound PROXY probe timed out");
                    return;
                }
            };
            let (stream, client_before_tls) = accepted;
            let stream = match maybe_passthrough(stream, client_before_tls, &state).await {
                PassthroughAction::Handled => return,
                PassthroughAction::Continue(stream) => stream,
            };
            let acceptor = tls.acceptor();
            let mut tls_stream = match tokio::time::timeout(idle, acceptor.accept(stream)).await {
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
            let after = match tokio::time::timeout(
                idle,
                apply_inbound_after_tls(
                    &mut tls_stream,
                    peer,
                    pp.inbound_enabled,
                    &pp.inbound_allowlist,
                    &pp.inbound_placement,
                ),
            )
            .await
            {
                Ok(Ok(Ok(v))) => v,
                Ok(Ok(Err(reason))) => {
                    warn!(
                        %peer,
                        reason = reason.as_str(),
                        "rejected inbound PROXY after TLS"
                    );
                    state
                        .audit
                        .emit_proxy_reject(&peer.to_string(), reason.as_str(), "after_tls");
                    return;
                }
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, %peer, "post-TLS PROXY probe failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer, "post-TLS PROXY probe timed out");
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
                async move { handle_request_with_tls(req, client, state, true, sni).await }
            });
            let res = if alpn.as_deref() == Some("h2") {
                http2::Builder::new(TokioExecutor::new())
                    .timer(TokioTimer::new())
                    .keep_alive_interval(Some(Duration::from_secs(30)))
                    .keep_alive_timeout(idle.min(Duration::from_secs(30)))
                    .serve_connection(io, svc)
                    .await
                    .map_err(io::Error::other)
            } else {
                http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(idle)
                    .serve_connection(io, svc)
                    .await
                    .map_err(io::Error::other)
            };
            if let Err(e) = res {
                tracing::debug!(error = %e, %peer, "HTTPS connection closed");
            }
        });
    }
}

fn build_redirect_response(
    req: &hyper::Request<hyper::body::Incoming>,
    https_port: u16,
    state: Option<&ProxyState>,
) -> hyper::Response<http_body_util::Full<Bytes>> {
    use http_body_util::Full;
    use hyper::{Response, StatusCode};

    let raw_host = req
        .headers()
        .get(hyper::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    let host_only = hostname_only(raw_host);
    if host_only.is_empty()
        || host_only
            .bytes()
            .any(|b| b <= 0x20 || b == b'/' || b == b'\\')
    {
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from_static(b"Bad Request")))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
    }
    if let Some(st) = state {
        let cfg = st.config.load();
        let known = cfg
            .routes
            .hosts
            .iter()
            .any(|h| h.host.eq_ignore_ascii_case(host_only));
        if !known {
            return Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"Not Found")))
                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
        }
    }
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .filter(|p| p.starts_with('/') && !p.starts_with("//"))
        .unwrap_or("/");
    let loc = if https_port == 443 {
        format!("https://{host_only}{path}")
    } else {
        format!("https://{host_only}:{https_port}{path}")
    };
    match Response::builder()
        .status(StatusCode::PERMANENT_REDIRECT)
        .header(hyper::header::LOCATION, loc)
        .body(Full::new(Bytes::new()))
    {
        Ok(resp) => resp,
        Err(_) => Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Full::new(Bytes::from_static(b"Bad Request")))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))),
    }
}

/// Optional HTTP→HTTPS redirect listener (standalone helper without route allowlist).
pub async fn serve_redirect(listener: TcpListener, https_port: u16) -> io::Result<()> {
    serve_redirect_inner(listener, https_port, None).await
}

/// Optional HTTP→HTTPS redirect listener with connection cap and configured-host check.
pub async fn serve_redirect_with_state(
    listener: TcpListener,
    https_port: u16,
    state: ProxyState,
) -> io::Result<()> {
    serve_redirect_inner(listener, https_port, Some(state)).await
}

async fn serve_redirect_inner(
    listener: TcpListener,
    https_port: u16,
    state: Option<ProxyState>,
) -> io::Result<()> {
    info!(addr = %listener.local_addr()?, "HTTP redirect listener ready");
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!(error = %e, "HTTP redirect accept error; backing off briefly");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let slot = match &state {
            Some(st) => match ConnectionGuard::acquire(st.limiter.clone()) {
                Some(g) => Some(g),
                None => {
                    warn!(%peer, "connection limit reached (redirect)");
                    continue;
                }
            },
            None => None,
        };
        let idle = state
            .as_ref()
            .map(|st| st.limiter.idle_timeout().max(Duration::from_secs(1)))
            .unwrap_or(Duration::from_secs(15));
        let state = state.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                let state = state.clone();
                async move {
                    Ok::<_, Infallible>(build_redirect_response(&req, https_port, state.as_ref()))
                }
            });
            let _ = tokio::time::timeout(
                idle,
                http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(idle)
                    .serve_connection(io, svc),
            )
            .await;
            let _ = peer;
        });
    }
}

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
    fn bootstrap_keys_are_unique_and_retired_certificate_is_rejected() {
        let (cert, key) = generate_self_signed(BOOTSTRAP_HOST).unwrap();
        let (_, other_key) = generate_self_signed(BOOTSTRAP_HOST).unwrap();
        assert!(key != other_key);
        server_config_from_pem(&cert, &key).unwrap();
        let err = server_config_from_pem(RETIRED_CERT, &key).unwrap_err();
        assert!(err.to_string().contains("retired shared bootstrap"));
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
