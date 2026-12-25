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
//! SNI/Host mismatch: always 421, but a ban only when a name is not configured.
//!
//! Browsers reuse an HTTP/2 connection for another name on the same certificate
//! and retry on a new connection after 421. That retry must not hit an IP ban.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sedat::config::{
    HostRoute, LimitsConfig, PassthroughRoute, PathRoute, ProxyProtocolConfig, RoutesConfig,
    SedatConfig, ServerConfig, TlsConfig,
};
use sedat::proxy::ProxyState;
use sedat::tls::{self, TlsState};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

const SITE_A: &str = "a.example.test";
const SITE_B: &str = "b.example.test";
const PASSTHROUGH: &str = "p.example.test";
const FOREIGN: &str = "evil.example.net";

struct Edge {
    addr: SocketAddr,
    audit_path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Edge {
    fn audit(&self) -> String {
        std::fs::read_to_string(&self.audit_path).unwrap_or_default()
    }
}

async fn spawn_upstream() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

async fn spawn_edge() -> Edge {
    let upstream = spawn_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let audit_path = dir.path().join("audit.jsonl");

    let mut logging = sedat::config::LoggingConfig::default();
    logging.audit_jsonl = audit_path.to_str().unwrap().into();
    let route = |host: &str| HostRoute {
        host: host.into(),
        paths: vec![PathRoute {
            prefix: "/".into(),
            upstream: upstream.clone(),
            ..Default::default()
        }],
    };
    let passthrough: PassthroughRoute = toml::from_str(&format!(
        "sni = \"{PASSTHROUGH}\"\nupstream = \"127.0.0.1:9\"\n"
    ))
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (cert, key) = tls::generate_self_signed("localhost").unwrap();
    let tls_state = TlsState::new(tls::server_config_from_pem(&cert, &key).unwrap());
    let cfg = SedatConfig {
        schema_version: 1,
        server: ServerConfig {
            listen_tls: addr.to_string(),
            ..Default::default()
        },
        tls: TlsConfig {
            require_pq_kex: false,
            enabled: true,
            cert_path: None,
            key_path: None,
        },
        acme: Default::default(),
        routes: RoutesConfig {
            hosts: vec![route(SITE_A), route(SITE_B)],
        },
        proxy_protocol: ProxyProtocolConfig {
            outbound: "off".into(),
            ..Default::default()
        },
        // Defaults on purpose: one attack strike bans.
        limits: LimitsConfig::default(),
        embedded_docs: Default::default(),
        experimental: Default::default(),
        logging,
        hardening: Default::default(),
        security_headers: Default::default(),
        passthrough: vec![passthrough],
    };
    let state = ProxyState::new(cfg);
    tokio::spawn(async move {
        let _ = tls::serve_https(listener, state, tls_state).await;
    });
    Edge {
        addr,
        audit_path,
        _dir: dir,
    }
}

type H2Client = h2::client::SendRequest<Bytes>;

/// Open a new HTTP/2 connection with the given SNI.
async fn connect(addr: SocketAddr, sni: &str) -> H2Client {
    tls::ensure_crypto_provider();
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from(sni.to_owned()).unwrap();
    let stream = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .unwrap();
    let (client, conn) = h2::client::handshake(stream).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

async fn get(client: &mut H2Client, host: &str) -> StatusCode {
    let req = Request::get(format!("https://{host}/app/"))
        .body(())
        .unwrap();
    let (resp, _) = client.send_request(req, true).unwrap();
    tokio::time::timeout(Duration::from_secs(3), resp)
        .await
        .expect("response timed out")
        .expect("response failed")
        .status()
}

#[tokio::test]
async fn reused_connection_between_own_sites_is_refused_without_ban() {
    let edge = spawn_edge().await;

    let mut open = connect(edge.addr, SITE_A).await;
    assert_eq!(get(&mut open, SITE_A).await, StatusCode::OK);
    assert_eq!(
        get(&mut open, SITE_B).await,
        StatusCode::MISDIRECTED_REQUEST
    );

    // The browser retries on a new connection with the matching SNI.
    let mut fresh = connect(edge.addr, SITE_B).await;
    assert_eq!(get(&mut fresh, SITE_B).await, StatusCode::OK);
    // The first connection stays usable for its own name.
    assert_eq!(get(&mut open, SITE_A).await, StatusCode::OK);

    let audit = edge.audit();
    assert!(
        audit.contains("\"reason\":\"misdirected_known_host\""),
        "{audit}"
    );
    assert!(!audit.contains("\"event\":\"ip_ban\""), "{audit}");
}

#[tokio::test]
async fn passthrough_name_on_reused_connection_does_not_ban() {
    let edge = spawn_edge().await;

    let mut open = connect(edge.addr, SITE_A).await;
    assert_eq!(
        get(&mut open, PASSTHROUGH).await,
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(get(&mut open, SITE_A).await, StatusCode::OK);
}

#[tokio::test]
async fn unknown_host_on_own_sni_still_bans() {
    let edge = spawn_edge().await;

    let mut open = connect(edge.addr, SITE_A).await;
    assert_eq!(
        get(&mut open, FOREIGN).await,
        StatusCode::MISDIRECTED_REQUEST
    );
    assert_eq!(get(&mut open, SITE_A).await, StatusCode::FORBIDDEN);

    let audit = edge.audit();
    assert!(
        audit.contains("\"reason\":\"sni_host_mismatch\""),
        "{audit}"
    );
    assert!(audit.contains("\"event\":\"ip_ban\""), "{audit}");
}

#[tokio::test]
async fn unknown_sni_with_own_host_still_bans() {
    let edge = spawn_edge().await;

    let mut open = connect(edge.addr, FOREIGN).await;
    assert_eq!(
        get(&mut open, SITE_A).await,
        StatusCode::MISDIRECTED_REQUEST
    );
    let mut fresh = connect(edge.addr, SITE_A).await;
    assert_eq!(get(&mut fresh, SITE_A).await, StatusCode::FORBIDDEN);
}

#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
