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
//! E8 / P13.1 — HTTP/3 (QUIC) attack corpus (mirror of P09.4 H2 corpus).
//!
//! **Not** a multi-GB archive: programmatic, capped runtime, tiny disk.
//! Success = listener enforces limits, survives malformed traffic, and continues
//! accepting legitimate connections afterwards.
//!
//! ```text
//! cargo test --features http3 --test h3_attack_corpus
//! ```
//!
//! Without `--features http3`, this binary reports a single skip test.

#[cfg(not(feature = "http3"))]
#[test]
fn h3_attack_corpus_skipped_without_feature() {
    eprintln!("skip: rebuild with `--features http3` to run the QUIC/H3 corpus");
}

#[cfg(feature = "http3")]
mod corpus {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use quinn::crypto::rustls::QuicClientConfig;
    use quinn::{ClientConfig, Endpoint};
    use rustls::ClientConfig as RustlsClientConfig;
    use sedat::config::{
        HostRoute, PathRoute, ProxyProtocolConfig, RoutesConfig, SedatConfig, ServerConfig,
    };
    use sedat::http3;
    use sedat::limits::Limiter;
    use sedat::proxy::ProxyState;
    use sedat::tls::TlsState;
    use tokio::net::UdpSocket;
    use tokio::time::timeout;

    /// Hard caps — keep Docker CI fast and disk/RAM tiny.
    const MAX_FLOOD_CONNECTIONS: usize = 16;
    const SERVER_MAX_H3_CONN: usize = 4;
    const SERVER_MAX_H3_STREAMS: usize = 8;
    const TEST_TIMEOUT: Duration = Duration::from_secs(10);
    const UDP_JUNK_PACKETS: usize = 64;
    const UDP_JUNK_SIZE: usize = 1200;

    fn h3_state(max_conn: usize, max_streams: usize) -> (ProxyState, TlsState, Arc<Limiter>) {
        sedat::tls::ensure_crypto_provider();
        let (cert, key) = sedat::tls::generate_self_signed("localhost").unwrap();
        let sc = sedat::tls::server_config_from_pem(&cert, &key).unwrap();
        let tls_state = TlsState::new(sc);
        let limits = sedat::config::LimitsConfig {
            max_h3_connections: max_conn,
            max_h3_streams: max_streams,
            request_timeout_secs: 2,
            ..Default::default()
        };
        let cfg = SedatConfig {
            schema_version: 1,
            server: ServerConfig {
                listen: "127.0.0.1:0".into(),
                listen_tls: "127.0.0.1:0".into(),
                ..Default::default()
            },
            tls: Default::default(),
            acme: Default::default(),
            routes: RoutesConfig {
                hosts: vec![HostRoute {
                    host: "localhost".into(),
                    paths: vec![PathRoute {
                        prefix: "/".into(),
                        upstream: "http://127.0.0.1:9".into(),
                        ..Default::default()
                    }],
                }],
            },
            proxy_protocol: ProxyProtocolConfig::default(),
            limits: limits.clone(),
            embedded_docs: Default::default(),
            experimental: sedat::config::ExperimentalConfig { h3: true },
            logging: Default::default(),
            hardening: Default::default(),
            security_headers: Default::default(),
            passthrough: vec![],
        };
        let limiter = Limiter::new(limits);
        (ProxyState::new(cfg), tls_state, limiter)
    }

    async fn spawn_h3() -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        drop(sock);
        let (state, tls, lim) = h3_state(SERVER_MAX_H3_CONN, SERVER_MAX_H3_STREAMS);
        tokio::spawn(async move {
            let _ = http3::serve_http3(addr, state, tls, lim).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        addr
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

    fn quic_client() -> Endpoint {
        sedat::tls::ensure_crypto_provider();
        let mut crypto = RustlsClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth();
        crypto.alpn_protocols = vec![b"h3".to_vec()];
        let quic = QuicClientConfig::try_from(crypto).expect("quic client crypto");
        let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(ClientConfig::new(Arc::new(quic)));
        endpoint
    }

    #[tokio::test]
    async fn connection_flood_stays_within_caps() {
        let addr = spawn_h3().await;
        let endpoint = quic_client();

        let run = async {
            // Open more concurrent connections than SERVER_MAX_H3_CONN and keep them alive.
            let mut active = Vec::new();
            let mut rejected = 0usize;
            for _ in 0..MAX_FLOOD_CONNECTIONS {
                match timeout(
                    Duration::from_millis(600),
                    endpoint.connect(addr, "localhost").unwrap(),
                )
                .await
                {
                    Ok(Ok(conn)) => active.push(conn),
                    Ok(Err(_)) | Err(_) => rejected += 1,
                }
            }
            assert!(
                !active.is_empty(),
                "at least one legitimate QUIC connection should succeed"
            );
            assert!(
                rejected > 0,
                "expected server H3 connection cap ({SERVER_MAX_H3_CONN}) to reject excess connections (accepted={}, rejected={rejected})",
                active.len()
            );
            assert!(
                active.len() <= SERVER_MAX_H3_CONN,
                "active connections ({}) exceeded SERVER_MAX_H3_CONN ({SERVER_MAX_H3_CONN})",
                active.len()
            );

            // Release all held connections and verify server recovers cleanly.
            for conn in active {
                conn.close(0u32.into(), b"release");
            }
            tokio::time::sleep(Duration::from_millis(200)).await;

            let recovery = timeout(
                Duration::from_secs(2),
                endpoint.connect(addr, "localhost").unwrap(),
            )
            .await
            .expect("recovery connect timed out")
            .expect("server must accept fresh QUIC connection after flood release");
            recovery.close(0u32.into(), b"done");
        };

        timeout(TEST_TIMEOUT, run)
            .await
            .expect("connection flood exceeded runtime cap");
        endpoint.close(0u32.into(), b"done");
    }

    #[tokio::test]
    async fn udp_junk_amplification_probe_no_panic() {
        let addr = spawn_h3().await;
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let junk = vec![0xA5u8; UDP_JUNK_SIZE];
        let run = async {
            for _ in 0..UDP_JUNK_PACKETS {
                let _ = sock.send_to(&junk, addr).await;
            }
            // Brief soak — server must stay alive and accept a real QUIC handshake.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let endpoint = quic_client();
            let conn = timeout(
                Duration::from_secs(2),
                endpoint.connect(addr, "localhost").unwrap(),
            )
            .await
            .expect("post-junk QUIC connect timed out")
            .expect("server must still accept QUIC after UDP junk flood");
            conn.close(0u32.into(), b"done");
            endpoint.close(0u32.into(), b"done");
        };
        timeout(TEST_TIMEOUT, run)
            .await
            .expect("UDP junk probe exceeded runtime cap");
    }

    #[tokio::test]
    async fn stream_open_storm_on_accepted_conn() {
        let addr = spawn_h3().await;
        let endpoint = quic_client();
        let run = async {
            let conn = timeout(
                Duration::from_secs(3),
                endpoint.connect(addr, "localhost").unwrap(),
            )
            .await
            .expect("initial QUIC handshake timed out")
            .expect("initial QUIC handshake failed");
            // Storm bi-directional opens past SERVER_MAX_H3_STREAMS; server must not panic.
            for _ in 0..32 {
                if timeout(Duration::from_millis(50), conn.open_bi())
                    .await
                    .is_err()
                {
                    break;
                }
            }
            conn.close(0u32.into(), b"storm-done");
            tokio::time::sleep(Duration::from_millis(100)).await;

            // Server remains responsive to a fresh connection afterwards.
            let healthy = timeout(
                Duration::from_secs(2),
                endpoint.connect(addr, "localhost").unwrap(),
            )
            .await
            .expect("post-storm connect timed out")
            .expect("server must accept connection after stream storm");
            healthy.close(0u32.into(), b"done");
        };
        timeout(TEST_TIMEOUT, run)
            .await
            .expect("stream storm exceeded runtime cap");
        endpoint.close(0u32.into(), b"done");
    }
}
