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
//! HTTP/2 Continuations / HPACK-bomb negative corpus (beyond hyper defaults).
//!
//! These tests craft raw TLS+h2 frames, assert that the server actively rejects
//! or closes the abusive connection without hanging, and verify that a fresh
//! HTTP/2 request still succeeds afterwards.

use std::convert::Infallible;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sedat::config::{
    HostRoute, PathRoute, ProxyProtocolConfig, RoutesConfig, SedatConfig, ServerConfig, TlsConfig,
};
use sedat::proxy::ProxyState;
use sedat::tls::{self, TlsState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

const H2_FLAG_END_STREAM: u8 = 0x01;
const H2_FLAG_END_HEADERS: u8 = 0x04;
const H2_FRAME_HEADERS: u8 = 0x01;
const H2_FRAME_RST_STREAM: u8 = 0x03;
const H2_FRAME_SETTINGS: u8 = 0x04;
const H2_FRAME_GOAWAY: u8 = 0x07;
const H2_FRAME_CONTINUATION: u8 = 0x09;

async fn spawn_upstream() -> String {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = up.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(s);
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(|_req: Request<hyper::body::Incoming>| async {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"ok")))
                                    .unwrap(),
                            )
                        }),
                    )
                    .await;
            });
        }
    });
    format!("http://{up_addr}")
}

fn h2_cfg(listen_hint: &str, upstream: &str) -> (SedatConfig, TlsState) {
    let (cert, key) = tls::generate_self_signed("localhost").unwrap();
    let sc = tls::server_config_from_pem(&cert, &key).unwrap();
    let tls_state = TlsState::new(sc);
    let cfg = SedatConfig {
        schema_version: 1,
        server: ServerConfig {
            listen: "127.0.0.1:0".into(),
            listen_tls: listen_hint.into(),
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
            hosts: vec![HostRoute {
                host: "localhost".into(),
                paths: vec![PathRoute {
                    prefix: "/".into(),
                    upstream: upstream.into(),
                    ..Default::default()
                }],
            }],
        },
        proxy_protocol: ProxyProtocolConfig {
            outbound: "off".into(),
            ..Default::default()
        },
        limits: {
            let mut l = sedat::config::LimitsConfig::default();
            l.max_header_bytes = 4096;
            l.max_headers = 32;
            l.request_timeout_secs = 2;
            // Disable IP ban here so the post-attack health check from 127.0.0.1 succeeds.
            l.ban_duration_secs = 0;
            l
        },
        embedded_docs: Default::default(),
        experimental: Default::default(),
        logging: Default::default(),
        hardening: Default::default(),
        security_headers: Default::default(),
        passthrough: vec![],
    };
    (cfg, tls_state)
}

async fn spawn_https() -> (std::net::SocketAddr, Vec<u8>, Vec<u8>) {
    let upstream = spawn_upstream().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (cert, key) = tls::generate_self_signed("localhost").unwrap();
    let sc = tls::server_config_from_pem(&cert, &key).unwrap();
    let tls_state = TlsState::new(sc);
    let (cfg, _) = h2_cfg(&addr.to_string(), &upstream);
    let state = ProxyState::new(cfg);
    tokio::spawn(async move {
        let _ = tls::serve_https(listener, state, tls_state).await;
    });
    tokio::time::sleep(Duration::from_millis(40)).await;
    (addr, cert, key)
}

fn h2_frame(ty: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + payload.len());
    let len = payload.len() as u32;
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(ty);
    out.push(flags);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn tls_client(addr: std::net::SocketAddr) -> tokio_rustls::client::TlsStream<TcpStream> {
    use rustls::pki_types::ServerName;
    use rustls::ClientConfig;
    use std::sync::Arc;

    sedat::tls::ensure_crypto_provider();
    // Accept self-signed for corpus tests.
    let mut config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    connector.connect(name, tcp).await.unwrap()
}

#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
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

/// Drain frames from an attacked H2 connection until the server sends GOAWAY,
/// RST_STREAM, an error response, EOF, or TCP reset. Fails if the server hangs.
async fn assert_h2_rejects_or_closes(tls: &mut tokio_rustls::client::TlsStream<TcpStream>) {
    let mut data = Vec::new();
    let mut chunk = [0u8; 512];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            panic!(
                "server neither closed nor sent GOAWAY/RST_STREAM within 3s (read {} bytes)",
                data.len()
            );
        }
        match tokio::time::timeout(remaining, tls.read(&mut chunk)).await {
            Err(_) => {
                panic!(
                    "server neither closed nor sent GOAWAY/RST_STREAM within 3s (read {} bytes)",
                    data.len()
                );
            }
            Ok(Ok(0)) | Ok(Err(_)) => return, // clean close or TCP reset
            Ok(Ok(n)) => {
                data.extend_from_slice(&chunk[..n]);
                // Parse complete H2 frames in buffer; ignore initial SETTINGS/WINDOW_UPDATE.
                let mut offset = 0usize;
                while data.len().saturating_sub(offset) >= 9 {
                    let len = ((data[offset] as usize) << 16)
                        | ((data[offset + 1] as usize) << 8)
                        | (data[offset + 2] as usize);
                    let ty = data[offset + 3];
                    if data.len() - offset < 9 + len {
                        break;
                    }
                    if ty == H2_FRAME_GOAWAY || ty == H2_FRAME_RST_STREAM || ty == H2_FRAME_HEADERS
                    {
                        return;
                    }
                    offset += 9 + len;
                }
            }
        }
    }
}

/// Prove the server is still healthy after the attack by completing a valid H2 request.
async fn assert_h2_still_serves_valid_request(addr: std::net::SocketAddr) {
    let tls = tls_client(addr).await;
    let (mut send_request, conn) = h2::client::handshake(tls)
        .await
        .expect("fresh H2 handshake after attack");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("GET")
        .uri("https://localhost/")
        .body(())
        .unwrap();
    let (resp_fut, _stream) = send_request
        .send_request(req, true)
        .expect("send valid H2 request");
    let resp = tokio::time::timeout(Duration::from_secs(3), resp_fut)
        .await
        .expect("valid H2 response timed out")
        .expect("valid H2 response failed");
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn continuation_flood_closes_or_rejects() {
    let (addr, _, _) = spawn_https().await;
    let mut tls = tls_client(addr).await;

    // Client preface + empty SETTINGS
    tls.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    tls.write_all(&h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]))
        .await
        .unwrap();

    // HEADERS with END_STREAM (0x01) and WITHOUT END_HEADERS (0x04), followed by
    // a CONTINUATION flood (true CVE-2024-27316 / CONTINUATION-bomb shape).
    let mut headers_payload = vec![0x82, 0x87, 0x84];
    headers_payload.push(0x00); // literal without indexing, new name
    headers_payload.push(0x0a); // name len
    headers_payload.extend_from_slice(b":authority");
    headers_payload.push(0x09);
    headers_payload.extend_from_slice(b"localhost");
    tls.write_all(&h2_frame(
        H2_FRAME_HEADERS,
        H2_FLAG_END_STREAM,
        1,
        &headers_payload,
    ))
    .await
    .unwrap();

    let junk = vec![0u8; 1024];
    let mut closed_early = false;
    for _ in 0..64 {
        if tls
            .write_all(&h2_frame(H2_FRAME_CONTINUATION, 0x00, 1, &junk))
            .await
            .is_err()
        {
            closed_early = true;
            break;
        }
    }
    if !closed_early {
        let _ = tls
            .write_all(&h2_frame(
                H2_FRAME_CONTINUATION,
                H2_FLAG_END_HEADERS,
                1,
                &junk,
            ))
            .await;
        assert_h2_rejects_or_closes(&mut tls).await;
    }

    assert_h2_still_serves_valid_request(addr).await;
}

#[tokio::test]
async fn oversized_single_headers_frame_handled() {
    let (addr, _, _) = spawn_https().await;
    let mut tls = tls_client(addr).await;
    tls.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    tls.write_all(&h2_frame(H2_FRAME_SETTINGS, 0, 0, &[]))
        .await
        .unwrap();

    // One huge HEADERS payload exceeding configured max_header_bytes / max_headers.
    let mut payload = vec![0x82, 0x87, 0x84];
    for i in 0..200 {
        let name = format!("x-bomb-{i}");
        let val = "A".repeat(64);
        payload.push(0x00);
        payload.push(name.len() as u8);
        payload.extend_from_slice(name.as_bytes());
        payload.push(val.len() as u8);
        payload.extend_from_slice(val.as_bytes());
    }
    let write_res = tls
        .write_all(&h2_frame(
            H2_FRAME_HEADERS,
            H2_FLAG_END_STREAM | H2_FLAG_END_HEADERS,
            1,
            &payload,
        ))
        .await;
    if write_res.is_ok() {
        assert_h2_rejects_or_closes(&mut tls).await;
    }

    assert_h2_still_serves_valid_request(addr).await;
}
