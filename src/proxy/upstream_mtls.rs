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
//! Optional TLS / mTLS client config for HTTPS upstreams.

use std::io;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

use dashmap::DashMap;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};

use crate::tls::{certs_from_pem, ensure_crypto_provider, private_key_from_pem};

type CacheKey = (
    String,
    String,
    String,
    Option<SystemTime>,
    Option<SystemTime>,
    Option<SystemTime>,
);

fn upstream_tls_cache() -> &'static DashMap<CacheKey, Arc<ClientConfig>> {
    static CACHE: OnceLock<DashMap<CacheKey, Arc<ClientConfig>>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

fn file_mtime(path: &str) -> Option<SystemTime> {
    if path.is_empty() {
        return None;
    }
    std::fs::metadata(path).ok()?.modified().ok()
}

/// PEM paths for optional upstream TLS client auth / custom CA.
#[derive(Debug, Clone, Default)]
pub struct UpstreamTlsPaths<'a> {
    /// Client certificate PEM path (empty = no client auth).
    pub cert: &'a str,
    /// Client private key PEM path.
    pub key: &'a str,
    /// CA PEM to verify the upstream server (empty = webpki roots).
    pub ca: &'a str,
}

/// Build a rustls `ClientConfig` for an HTTPS upstream.
///
/// - Empty cert+key → no client authentication (TLS only).
/// - Both cert+key set → mTLS client certificate.
/// - Empty CA → public [`webpki_roots`] trust store.
/// - CA set → only that PEM trust anchors (typical for private upstream CAs).
pub fn build_upstream_client_config(paths: &UpstreamTlsPaths<'_>) -> io::Result<Arc<ClientConfig>> {
    ensure_crypto_provider();

    let ca = paths.ca.trim();
    let cert = paths.cert.trim();
    let key = paths.key.trim();

    let has_cert = !cert.is_empty();
    let has_key = !key.is_empty();
    if has_cert != has_key {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "upstream_mtls_cert and upstream_mtls_key must both be set or both empty",
        ));
    }

    let cache_key: CacheKey = (
        ca.to_string(),
        cert.to_string(),
        key.to_string(),
        file_mtime(ca),
        file_mtime(cert),
        file_mtime(key),
    );
    let cache = upstream_tls_cache();
    if let Some(hit) = cache.get(&cache_key) {
        return Ok(Arc::clone(hit.value()));
    }

    let mut roots = RootCertStore::empty();
    if ca.is_empty() {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    } else {
        let ca_pem = crate::tls::read_pem_file(Path::new(ca), "upstream mTLS CA bundle")?;
        let cas = certs_from_pem(&ca_pem)?;
        for der in cas {
            roots
                .add(der)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
    }

    let builder = ClientConfig::builder().with_root_certificates(roots);

    let mut cfg = if has_cert {
        let certs = load_certs(Path::new(cert))?;
        let key = load_private_key(Path::new(key))?;
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
    } else {
        builder.with_no_client_auth()
    };

    // Upstream HTTP/1.1 only in the manual PROXY+HTTP write path.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let arc = Arc::new(cfg);
    // Keep cache bounded in case of many distinct temporary paths in tests/reloads.
    if cache.len() >= 128 {
        cache.clear();
    }
    cache.insert(cache_key, Arc::clone(&arc));
    Ok(arc)
}

fn load_certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    certs_from_pem(&crate::tls::read_pem_file(
        path,
        "upstream mTLS client certificate",
    )?)
}

fn load_private_key(path: &Path) -> io::Result<PrivateKeyDer<'static>> {
    private_key_from_pem(&crate::tls::read_pem_file(
        path,
        "upstream mTLS client private key",
    )?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    };
    use std::fs;
    use tempfile::tempdir;

    fn write_pem_pair(dir: &Path, name: &str, cert_pem: &str, key_pem: &str) -> (String, String) {
        let cert = dir.join(format!("{name}.crt"));
        let key = dir.join(format!("{name}.key"));
        fs::write(&cert, cert_pem).unwrap();
        fs::write(&key, key_pem).unwrap();
        (
            cert.to_string_lossy().into_owned(),
            key.to_string_lossy().into_owned(),
        )
    }

    #[test]
    fn builds_mtls_config_with_custom_ca() {
        let dir = tempdir().unwrap();
        let mut ca_params = CertificateParams::new(vec!["SedatTestCA".into()]).unwrap();
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "SedatTestCA");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut client_params = CertificateParams::new(vec!["sedat-client".into()]).unwrap();
        client_params
            .distinguished_name
            .push(DnType::CommonName, "sedat-client");
        client_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let client_key = KeyPair::generate().unwrap();
        let client_cert = client_params
            .signed_by(&client_key, &ca_cert, &ca_key)
            .unwrap();

        let ca_path = dir.path().join("ca.crt");
        fs::write(&ca_path, ca_cert.pem()).unwrap();
        let (cert, key) = write_pem_pair(
            dir.path(),
            "client",
            &client_cert.pem(),
            &client_key.serialize_pem(),
        );

        let cfg = build_upstream_client_config(&UpstreamTlsPaths {
            cert: &cert,
            key: &key,
            ca: &ca_path.to_string_lossy(),
        })
        .unwrap();
        assert!(cfg.alpn_protocols.contains(&b"http/1.1".to_vec()));
    }

    #[test]
    fn rejects_cert_without_key() {
        let err = build_upstream_client_config(&UpstreamTlsPaths {
            cert: "/tmp/x.crt",
            key: "",
            ca: "",
        })
        .unwrap_err();
        assert!(err.to_string().contains("both"));
    }
}
