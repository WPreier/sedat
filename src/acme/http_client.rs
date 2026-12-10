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
//! Shared HTTPS transport for every ACME environment.

use bytes::Bytes;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioExecutor;
use instant_acme::HttpClient;

/// Require an absolute HTTPS URI with an authority and no user credentials.
pub(crate) fn require_https(url: &str) -> Result<(), String> {
    let uri: http::Uri = url.parse().map_err(|_| "invalid HTTPS URI".to_string())?;
    if uri.scheme_str() != Some("https")
        || uri.host().is_none()
        || uri.authority().is_some_and(|a| a.as_str().contains('@'))
    {
        return Err("ACME requires an absolute HTTPS URI without credentials".into());
    }
    Ok(())
}

/// Build the same verified TLS connector for orders and renewal information.
/// An explicit PEM bundle replaces, rather than augments, native roots.
pub(crate) fn acme_https_connector(
    ca_bundle: Option<&str>,
) -> Result<hyper_rustls::HttpsConnector<HttpConnector>, String> {
    crate::tls::ensure_crypto_provider();
    let builder = hyper_rustls::HttpsConnectorBuilder::new();
    let builder = match ca_bundle {
        None => builder.with_native_roots().map_err(|e| e.to_string())?,
        Some(path) => {
            if path.trim().is_empty() {
                return Err("ACME CA bundle path is empty".into());
            }
            let pem = std::fs::read(path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    format!("ACME CA bundle does not exist: {path}. SeDat did not start.")
                } else {
                    format!("cannot read ACME CA bundle {path}: {e}")
                }
            })?;
            let mut roots = rustls::RootCertStore::empty();
            for cert in
                crate::tls::certs_from_pem(&pem).map_err(|e| format!("ACME CA bundle: {e}"))?
            {
                roots
                    .add(cert)
                    .map_err(|e| format!("ACME CA bundle: {e}"))?;
            }
            if roots.is_empty() {
                return Err("ACME CA bundle contains no trust anchors".into());
            }
            let tls = rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth();
            builder.with_tls_config(tls)
        }
    };
    Ok(builder.https_only().enable_http1().enable_http2().build())
}

/// Build an ACME client using the native trust store.
pub fn acme_http_client(directory: &str) -> Result<Box<dyn HttpClient>, String> {
    acme_http_client_with_ca(directory, None)
}

pub(crate) fn acme_http_client_with_ca(
    directory: &str,
    ca_bundle: Option<&str>,
) -> Result<Box<dyn HttpClient>, String> {
    require_https(directory)?;
    let https = acme_https_connector(ca_bundle)?;
    let client = HyperClient::builder(TokioExecutor::new())
        .build::<_, instant_acme::BodyWrapper<Bytes>>(https);
    Ok(Box::new(client))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_absolute_https() {
        assert!(require_https("https://localhost:14000/dir").is_ok());
        assert!(require_https("https://ca.example.invalid/dir").is_ok());
        for url in ["http://localhost/dir", "/dir", "https://user@localhost/dir"] {
            assert!(require_https(url).is_err());
        }
    }

    #[test]
    fn explicit_empty_or_missing_bundle_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("roots.pem");
        let p = path.to_str().unwrap();
        assert!(acme_https_connector(Some(p)).is_err());
        std::fs::write(&path, b"").unwrap();
        assert!(acme_https_connector(Some(p)).is_err());
    }
}
