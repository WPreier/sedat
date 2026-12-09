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
//! ACME parity integration against an explicitly provisioned private CA and real DNS.
//! Ignored by default because it needs an authorized isolated environment.

use sedat::acme::{self, AcmeManager, AcmePaths};

fn required(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("missing required test setting: {name}"))
}

#[tokio::test]
#[ignore = "requires qualified private CA, real DNS validation and synthetic .test names"]
async fn acme_private_ca_and_real_dns01() {
    let source = std::fs::read_to_string(required("SEDAT_TEST_CONFIG")).unwrap();
    let cfg = sedat::config::parse_toml(&source).expect("same config validation as production");
    assert!(cfg.acme.enabled);
    assert_eq!(cfg.acme.dns_provider, "webhook");
    assert!(
        cfg.acme.ca_bundle.is_some(),
        "explicit ACME trust anchors required"
    );
    assert!(
        cfg.acme.dns_ca_bundle.is_some(),
        "explicit DNS webhook trust anchors required"
    );
    assert_eq!(cfg.acme.domains.len(), 1);
    let domain = cfg.acme.domains[0].clone();
    let negative_domain = required("SEDAT_TEST_NEGATIVE_DOMAIN");
    assert!(domain.ends_with(".test") && negative_domain.ends_with(".test"));
    assert_ne!(domain, negative_domain);
    assert!(
        !sedat::acme::resolve_secret(
            sedat::acme::WEBHOOK_BEARER_ENV,
            cfg.acme.dns_webhook_bearer.as_deref(),
        )
        .is_empty(),
        "authenticated DNS webhook required"
    );
    sedat::tls::configure_crypto_provider(cfg.tls.require_pq_kex).unwrap();

    // Real negative challenge: use the existing production manual/file DNS procedure,
    // but deliberately do not publish its TXT record. Require CA invalid status;
    // a timeout, network failure or certificate failure is not a successful negative.
    let negative_state = tempfile::tempdir().unwrap();
    let mut negative = cfg.acme.clone();
    negative.domains = vec![negative_domain];
    negative.dns_provider = "file".into();
    negative.dns_file = negative_state
        .path()
        .join("unpublished.txt")
        .to_string_lossy()
        .into_owned();
    negative.dns_propagation_wait_secs = 0;
    let negative_paths = AcmePaths::new(negative_state.path());
    let negative_manager = AcmeManager::new(negative, negative_paths.clone(), None);
    let error = negative_manager
        .order_once()
        .await
        .expect_err("CA accepted an unpublished DNS challenge");
    assert_eq!(error, "ACME order became invalid");
    assert!(!negative_paths.cert_path.exists());

    // Positive: same production order, authenticated DNS provider and trust policy.
    let state = tempfile::tempdir().unwrap();
    let paths = AcmePaths::new(state.path());
    let mgr = AcmeManager::new(cfg.acme.clone(), paths.clone(), None);
    mgr.order_once()
        .await
        .expect("real DNS-01 order must issue");
    let cert = std::fs::read(&paths.cert_path).unwrap();
    let key = std::fs::read(&paths.key_path).unwrap();
    let server = sedat::tls::server_config_from_pem(&cert, &key).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    let bundle = std::fs::read(required("SEDAT_TEST_ISSUER_CA_BUNDLE")).unwrap();
    for cert in sedat::tls::certs_from_pem(&bundle).unwrap() {
        roots.add(cert).unwrap();
    }
    assert!(!roots.is_empty());
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server));
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(client));
    let (client_io, server_io) = tokio::io::duplex(1024 * 1024);
    let name = rustls::pki_types::ServerName::try_from(domain).unwrap();
    let (client_stream, _) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        tokio::try_join!(
            connector.connect(name, client_io),
            acceptor.accept(server_io)
        )
    })
    .await
    .expect("TLS handshake timeout")
    .expect("issued chain, hostname and key must verify");
    if cfg.tls.require_pq_kex {
        let session = client_stream.get_ref().1;
        assert_eq!(
            session.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            session.negotiated_key_exchange_group().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }
}

#[test]
fn pebble_directory_constant() {
    assert_eq!(acme::directory_url("pebble"), acme::PEBBLE_DIRECTORY);
}
