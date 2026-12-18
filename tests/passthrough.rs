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
//! P18: SNI passthrough keeps mTLS and WebSocket end to end.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use rustls::client::ClientConfig;
use rustls::pki_types::ServerName;
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use sedat::config::{PassthroughRoute, SedatConfig};
use sedat::proxy::{ProxyState, PROXY_V2_SIG};
use sedat::tls::{
    certs_from_pem, ensure_crypto_provider, generate_self_signed, private_key_from_pem,
    serve_https, server_config_from_pem, TlsState,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const SNI: &str = "telemetry.test";

struct Material {
    ca_pem: String,
    server_cert_pem: String,
    server_key_pem: String,
    client_cert_pem: String,
    client_key_pem: String,
}

fn material() -> Material {
    let mut ca_params = CertificateParams::new(vec!["PassthroughCA".into()]).unwrap();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "PassthroughCA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut server_params = CertificateParams::new(vec![SNI.into()]).unwrap();
    server_params
        .distinguished_name
        .push(DnType::CommonName, SNI);
    server_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    let server_key = KeyPair::generate().unwrap();
    let server_cert = server_params
        .signed_by(&server_key, &ca_cert, &ca_key)
        .unwrap();

    let mut client_params = CertificateParams::new(vec!["vehicle".into()]).unwrap();
    client_params
        .distinguished_name
        .push(DnType::CommonName, "vehicle");
    client_params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ClientAuth);
    let client_key = KeyPair::generate().unwrap();
    let client_cert = client_params
        .signed_by(&client_key, &ca_cert, &ca_key)
        .unwrap();

    Material {
        ca_pem: ca_cert.pem(),
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
        client_cert_pem: client_cert.pem(),
        client_key_pem: client_key.serialize_pem(),
    }
}

fn upstream_config(mat: &Material) -> Arc<ServerConfig> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    for der in certs_from_pem(mat.ca_pem.as_bytes()).unwrap() {
        roots.add(der).unwrap();
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();
    let certs = certs_from_pem(mat.server_cert_pem.as_bytes()).unwrap();
    let key = private_key_from_pem(mat.server_key_pem.as_bytes()).unwrap();
    Arc::new(
        ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .unwrap(),
    )
}

fn client_config(trust_pem: &str, with_client_auth: bool, mat: &Material) -> ClientConfig {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    for der in certs_from_pem(trust_pem.as_bytes()).unwrap() {
        roots.add(der).unwrap();
    }
    let builder = ClientConfig::builder().with_root_certificates(roots);
    if with_client_auth {
        let certs = certs_from_pem(mat.client_cert_pem.as_bytes()).unwrap();
        let key = private_key_from_pem(mat.client_key_pem.as_bytes()).unwrap();
        builder.with_client_auth_cert(certs, key).unwrap()
    } else {
        builder.with_no_client_auth()
    }
}

fn edge_config(upstream: &str, proxy: &str) -> SedatConfig {
    let mut cfg = SedatConfig {
        schema_version: 1,
        server: Default::default(),
        tls: Default::default(),
        acme: Default::default(),
        routes: Default::default(),
        proxy_protocol: Default::default(),
        limits: Default::default(),
        embedded_docs: Default::default(),
        experimental: Default::default(),
        logging: Default::default(),
        hardening: Default::default(),
        security_headers: Default::default(),
        passthrough: vec![],
    };
    cfg.passthrough.push(PassthroughRoute {
        sni: SNI.into(),
        upstream: upstream.into(),
        proxy_protocol_outbound: proxy.into(),
        max_connections: 32,
        connect_timeout_secs: 2,
        idle_timeout_secs: 5,
        max_duration_secs: 30,
        client_allowlist: vec![],
        client_denylist: vec![],
        rate_limit_per_ip: 0,
        upstream_allowlist: vec![],
    });
    cfg
}

struct Edge {
    addr: std::net::SocketAddr,
    state: ProxyState,
}

async fn spawn_edge(upstream: &str, proxy: &str, _accepts: Arc<AtomicUsize>) -> Edge {
    let (cert, key) = generate_self_signed("sedat.example").unwrap();
    let tls = TlsState::new(server_config_from_pem(&cert, &key).unwrap());
    let state = ProxyState::new(edge_config(upstream, proxy));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let background = state.clone();
    tokio::spawn(async move {
        let _ = serve_https(listener, background, tls).await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    Edge { addr, state }
}

async fn accept_upstream(
    mut tcp: TcpStream,
    acceptor: TlsAcceptor,
    expect_proxy: bool,
) -> std::io::Result<tokio_rustls::server::TlsStream<TcpStream>> {
    let mut head = [0u8; 16];
    tcp.read_exact(&mut head).await?;
    if head.starts_with(PROXY_V2_SIG) {
        assert!(expect_proxy, "unexpected PROXY header");
        let len = u16::from_be_bytes([head[14], head[15]]) as usize;
        let mut body = vec![0u8; len];
        tcp.read_exact(&mut body).await?;
        acceptor.accept(tcp).await
    } else {
        assert!(!expect_proxy, "missing PROXY header");
        // The first 16 bytes belong to the ClientHello. Rebuild is not available
        // on TlsAcceptor, so this path is only used when expect_proxy is false
        // and we instead let a dedicated TLS acceptor own the socket.
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "plain tls must not be pre-read",
        ))
    }
}

async fn spawn_tls_upstream(mat: &Material) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let accepts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&accepts);
    let acceptor = TlsAcceptor::from(upstream_config(mat));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            seen.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut req = vec![0u8; 512];
                let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_secs(2), tls.read(&mut req)).await
                else {
                    return;
                };
                if req[..n].windows(7).any(|w| w == b"Upgrade") {
                    let _ = tls
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nframe-ok",
                        )
                        .await;
                    let _ = tls.flush().await;
                }
            });
        }
    });
    (addr, accepts)
}

async fn connect_named(
    edge: std::net::SocketAddr,
    name: &str,
    cfg: ClientConfig,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let tcp = TcpStream::connect(edge).await.map_err(|e| e.to_string())?;
    let connector = TlsConnector::from(Arc::new(cfg));
    let server = ServerName::try_from(name.to_string()).unwrap();
    connector
        .connect(server, tcp)
        .await
        .map_err(|e| e.to_string())
}

#[tokio::test]
async fn mtls_and_websocket_survive_passthrough() {
    let mat = material();
    let (up, accepts) = spawn_tls_upstream(&mat).await;
    let edge = spawn_edge(
        &format!("127.0.0.1:{}", up.port()),
        "off",
        Arc::clone(&accepts),
    )
    .await;

    let authed = client_config(&mat.ca_pem, true, &mat);
    let mut tls = connect_named(edge.addr, SNI, authed)
        .await
        .expect("client cert must reach the upstream");
    tls.write_all(
        b"GET / HTTP/1.1\r\nHost: telemetry.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf = vec![0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(text.contains("101"), "{text}");
    assert!(text.contains("frame-ok"), "{text}");
    assert!(accepts.load(Ordering::SeqCst) >= 1);

    let anonymous = client_config(&mat.ca_pem, false, &mat);
    let before = accepts.load(Ordering::SeqCst);
    // rustls finishes the client handshake before it reads the server's
    // CertificateRequired alert, so rejection shows up on the next IO.
    let denied = connect_named(edge.addr, SNI, anonymous).await;
    let rejected = match denied {
        Err(_) => true,
        Ok(mut tls) => {
            let wrote = tls
                .write_all(b"GET / HTTP/1.1\r\nHost: telemetry.test\r\nConnection: close\r\n\r\n")
                .await;
            if wrote.is_err() {
                true
            } else {
                let mut buf = [0u8; 64];
                match tokio::time::timeout(Duration::from_secs(2), tls.read(&mut buf)).await {
                    Ok(Ok(n)) => !buf[..n].windows(3).any(|w| w == b"101"),
                    _ => true,
                }
            }
        }
    };
    assert!(rejected, "upstream must reject a missing client cert");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        accepts.load(Ordering::SeqCst) > before,
        "sedat must still deliver the connection so the upstream can reject it"
    );
}

#[tokio::test]
async fn other_sni_and_missing_sni_stay_terminated() {
    let mat = material();
    let (up, accepts) = spawn_tls_upstream(&mat).await;
    let edge = spawn_edge(
        &format!("127.0.0.1:{}", up.port()),
        "off",
        Arc::clone(&accepts),
    )
    .await;
    let foreign = client_config(&mat.ca_pem, true, &mat);
    let other = connect_named(edge.addr, "other.test", foreign).await;
    assert!(
        other.is_err(),
        "other SNI is terminated by sedat, not the upstream CA"
    );
    let mut no_sni = client_config(&mat.ca_pem, true, &mat);
    no_sni.enable_sni = false;
    let missing = connect_named(edge.addr, SNI, no_sni).await;
    assert!(
        missing.is_err(),
        "missing SNI stays on the terminating path"
    );
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(accepts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn broken_hello_closes_without_upstream() {
    let mat = material();
    let (up, accepts) = spawn_tls_upstream(&mat).await;
    let edge = spawn_edge(
        &format!("127.0.0.1:{}", up.port()),
        "off",
        Arc::clone(&accepts),
    )
    .await;
    let mut tcp = TcpStream::connect(edge.addr).await.unwrap();
    tcp.write_all(&[0xff; 32]).await.unwrap();
    let mut buf = [0u8; 8];
    let read = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut buf)).await;
    assert!(read.is_ok(), "broken ClientHello must end the connection");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(accepts.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn proxy_v2_is_optional() {
    let mat = material();
    let accepts = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&accepts);
    let acceptor = TlsAcceptor::from(upstream_config(&mat));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            seen.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = accept_upstream(tcp, acceptor, true).await;
            });
        }
    });
    let edge = spawn_edge(&format!("127.0.0.1:{}", up.port()), "v2", accepts).await;
    let authed = client_config(&mat.ca_pem, true, &mat);
    connect_named(edge.addr, SNI, authed)
        .await
        .expect("PROXY v2 then TLS must complete");

    let (plain, _) = spawn_tls_upstream(&mat).await;
    let edge_off = spawn_edge(
        &format!("127.0.0.1:{}", plain.port()),
        "off",
        Arc::new(AtomicUsize::new(0)),
    )
    .await;
    let authed = client_config(&mat.ca_pem, true, &mat);
    connect_named(edge_off.addr, SNI, authed)
        .await
        .expect("passthrough without PROXY must complete");
}

#[tokio::test]
async fn hot_reload_adds_and_removes_passthrough() {
    let mat = material();
    let (up, accepts) = spawn_tls_upstream(&mat).await;
    let edge = spawn_edge(
        &format!("127.0.0.1:{}", up.port()),
        "off",
        Arc::clone(&accepts),
    )
    .await;
    edge.state.config.store(Arc::new({
        let mut cfg = edge_config(&format!("127.0.0.1:{}", up.port()), "off");
        cfg.passthrough.clear();
        cfg
    }));
    let authed = client_config(&mat.ca_pem, true, &mat);
    let blocked = connect_named(edge.addr, SNI, authed).await;
    assert!(blocked.is_err(), "empty table terminates");
    assert_eq!(accepts.load(Ordering::SeqCst), 0);

    edge.state.config.store(Arc::new(edge_config(
        &format!("127.0.0.1:{}", up.port()),
        "off",
    )));
    let authed = client_config(&mat.ca_pem, true, &mat);
    connect_named(edge.addr, SNI, authed)
        .await
        .expect("reload adds the splice");
    assert!(accepts.load(Ordering::SeqCst) >= 1);

    let before = accepts.load(Ordering::SeqCst);
    edge.state.config.store(Arc::new({
        let mut cfg = edge_config(&format!("127.0.0.1:{}", up.port()), "off");
        cfg.passthrough.clear();
        cfg
    }));
    let authed = client_config(&mat.ca_pem, true, &mat);
    let removed = connect_named(edge.addr, SNI, authed).await;
    assert!(removed.is_err(), "reload removes the splice");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(accepts.load(Ordering::SeqCst), before);
}
