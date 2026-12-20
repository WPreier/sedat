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
//! Phase 2 integration: HTTP/1.1 proxy → mock upstream.

use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sedat::config::{
    HostRoute, PathRoute, ProxyProtocolConfig, RoutesConfig, SedatConfig, ServerConfig,
};
use sedat::proxy::{handle_request, resolve_route, ProxyState};
use tokio::net::TcpListener;

async fn mock_upstream(
    req: Request<hyper::body::Incoming>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let collected = req
        .into_body()
        .collect()
        .await
        .map(|c| c.to_bytes())
        .unwrap_or_default();
    let body = if method == hyper::Method::POST {
        format!(
            "upstream-ok path={path} echo={}",
            String::from_utf8_lossy(&collected)
        )
    } else {
        format!("upstream-ok path={path}")
    };
    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}

/// Captures the inbound `x-request-id` seen by the upstream.
async fn mock_upstream_capture_rid(
    req: Request<hyper::body::Incoming>,
    seen: Arc<Mutex<Option<String>>>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    let rid = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    *seen.lock().unwrap() = rid;
    let body = format!("upstream-ok path={}", req.uri().path());
    Ok(Response::builder()
        .status(StatusCode::OK)
        .body(Full::new(Bytes::from(body)))
        .unwrap())
}

fn test_config(upstream: &str) -> SedatConfig {
    SedatConfig {
        schema_version: 1,
        server: ServerConfig::default(),
        tls: Default::default(),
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
            inbound_enabled: false,
            inbound_allowlist: vec![],
            inbound_placement: "before_tls".into(),
        },
        limits: Default::default(),
        embedded_docs: Default::default(),
        experimental: Default::default(),
        logging: Default::default(),
        hardening: Default::default(),
        security_headers: Default::default(),
        passthrough: vec![],
    }
}

#[tokio::test]
async fn proxies_known_host() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = up.accept().await.unwrap();
            let io = TokioIo::new(s);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(io, service_fn(mock_upstream))
                    .await;
            });
        }
    });

    let cfg = test_config(&format!("http://{up_addr}"));
    let state = ProxyState::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let st = st.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let st = st.clone();
                    async move { handle_request(req, peer, st, None).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/hello")
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().contains_key("content-security-policy"));
    assert!(resp.headers().contains_key("permissions-policy"));
    assert!(resp.headers().contains_key("referrer-policy"));
    // Plaintext listener → no HSTS
    assert!(!resp.headers().contains_key("strict-transport-security"));
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(
        String::from_utf8_lossy(&bytes).contains("upstream-ok"),
        "body={:?}",
        String::from_utf8_lossy(&bytes)
    );
}

#[test]
fn unknown_host_rejects() {
    let cfg = test_config("http://127.0.0.1:9");
    assert!(resolve_route(&cfg.routes, "unknown.example", "/").is_none());
}

#[test]
fn embedded_docs_route() {
    let cfg = test_config("http://127.0.0.1:9");
    assert!(sedat::embed::maybe_serve(&cfg.embedded_docs, "/sedat").is_some());
}

#[tokio::test]
async fn forwards_and_echoes_request_id() {
    let seen = Arc::new(Mutex::new(None));
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let seen_up = seen.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = up.accept().await.unwrap();
            let seen = seen_up.clone();
            let io = TokioIo::new(s);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req| {
                            let seen = seen.clone();
                            async move { mock_upstream_capture_rid(req, seen).await }
                        }),
                    )
                    .await;
            });
        }
    });

    let cfg = test_config(&format!("http://{up_addr}"));
    let state = ProxyState::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let st = st.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let st = st.clone();
                    async move { handle_request(req, peer, st, None).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/rid")
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let echoed = resp
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .expect("response must echo x-request-id")
        .to_owned();
    assert_eq!(echoed.len(), 32);
    let upstream = seen
        .lock()
        .unwrap()
        .clone()
        .expect("upstream saw x-request-id");
    assert_eq!(upstream, echoed);
}

#[tokio::test]
async fn propagates_client_request_id() {
    let seen = Arc::new(Mutex::new(None));
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let seen_up = seen.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = up.accept().await.unwrap();
            let seen = seen_up.clone();
            let io = TokioIo::new(s);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(
                        io,
                        service_fn(move |req| {
                            let seen = seen.clone();
                            async move { mock_upstream_capture_rid(req, seen).await }
                        }),
                    )
                    .await;
            });
        }
    });

    let cfg = test_config(&format!("http://{up_addr}"));
    let state = ProxyState::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let st = st.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let st = st.clone();
                    async move { handle_request(req, peer, st, None).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    let client_id = "client-corr-42";
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/rid-prop")
        .header("host", "localhost")
        .header("x-request-id", client_id)
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let echoed = resp
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap();
    assert_eq!(echoed, client_id);
    let upstream = seen.lock().unwrap().clone().unwrap();
    assert_eq!(upstream, client_id);
}

#[tokio::test]
async fn post_body_streams_chunked_to_upstream() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = up.accept().await.unwrap();
            let io = TokioIo::new(s);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(io, service_fn(mock_upstream))
                    .await;
            });
        }
    });

    let cfg = test_config(&format!("http://{up_addr}"));
    let state = ProxyState::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let st = st.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let st = st.clone();
                    async move { handle_request(req, peer, st, None).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("POST")
        .uri("/echo")
        .header("host", "localhost")
        .body(Full::new(Bytes::from_static(b"chunk-me")))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("echo=chunk-me"), "unexpected body: {text}");
}

#[tokio::test]
async fn oversize_body_fail_closed_413() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = up.accept().await.unwrap();
            let io = TokioIo::new(s);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(io, service_fn(mock_upstream))
                    .await;
            });
        }
    });

    let mut cfg = test_config(&format!("http://{up_addr}"));
    cfg.limits.max_body_bytes = 16;
    let state = ProxyState::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let st = st.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let st = st.clone();
                    async move { handle_request(req, peer, st, None).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .method("POST")
        .uri("/big")
        .header("host", "localhost")
        .body(Full::new(Bytes::from(vec![b'x'; 64])))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn client_denylist_returns_403() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = up.accept().await.unwrap();
            let io = TokioIo::new(s);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(io, service_fn(mock_upstream))
                    .await;
            });
        }
    });

    let mut cfg = test_config(&format!("http://{up_addr}"));
    cfg.routes.hosts[0].paths[0].client_denylist = vec!["127.0.0.1".into()];
    let state = ProxyState::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let st = st.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let st = st.clone();
                    async move { handle_request(req, peer, st, None).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/")
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn upstream_timeout_returns_504() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    // Accept then hang — never send HTTP response.
    tokio::spawn(async move {
        loop {
            let (_s, _) = up.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    });

    let mut cfg = test_config(&format!("http://{up_addr}"));
    cfg.routes.hosts[0].paths[0].request_timeout_secs = Some(1);
    cfg.routes.hosts[0].paths[0].response_timeout_secs = Some(1);
    let state = ProxyState::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let st = st.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let st = st.clone();
                    async move { handle_request(req, peer, st, None).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/")
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
}

#[tokio::test]
async fn pool_retries_next_member_on_connect_fail() {
    let good = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let good_addr = good.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = good.accept().await.unwrap();
            let io = TokioIo::new(s);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(io, service_fn(mock_upstream))
                    .await;
            });
        }
    });

    // Closed port → connect fail; pool should fall through to good member.
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);

    let mut cfg = test_config(&format!("http://{dead_addr}"));
    cfg.routes.hosts[0].paths[0].upstreams =
        vec![format!("http://{dead_addr}"), format!("http://{good_addr}")];
    cfg.routes.hosts[0].paths[0].upstream_policy = "first".into();
    cfg.routes.hosts[0].paths[0].retry_max = 1;
    let state = ProxyState::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let st = st.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let st = st.clone();
                    async move { handle_request(req, peer, st, None).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/")
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn route_rate_limit_returns_429() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = up.accept().await.unwrap();
            let io = TokioIo::new(s);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(io, service_fn(mock_upstream))
                    .await;
            });
        }
    });

    let mut cfg = test_config(&format!("http://{up_addr}"));
    // Generous global; tight per-route.
    cfg.limits.rate_limit_per_ip = 1000;
    cfg.limits.rate_limit_burst = 1000;
    cfg.limits.ban_after_rate_limit_strikes = 0;
    cfg.routes.hosts[0].paths[0].rate_limit_per_ip = Some(1);
    cfg.routes.hosts[0].paths[0].rate_limit_burst = Some(1);
    let state = ProxyState::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let st = st.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let st = st.clone();
                    async move { handle_request(req, peer, st, None).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;

    async fn once(addr: std::net::SocketAddr) -> StatusCode {
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .uri("/")
            .header("host", "localhost")
            .body(Full::new(Bytes::new()))
            .unwrap();
        sender.send_request(req).await.unwrap().status()
    }

    assert_eq!(once(addr).await, StatusCode::OK);
    assert_eq!(once(addr).await, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn all_upstreams_down_returns_503() {
    let dead_a = "http://127.0.0.1:1";
    let dead_b = "http://127.0.0.1:2";
    let mut cfg = test_config(dead_a);
    cfg.routes.hosts[0].paths[0].upstreams = vec![dead_a.into(), dead_b.into()];
    cfg.routes.hosts[0].paths[0].upstream_health_interval_secs = 5;
    let state = ProxyState::new(cfg);
    state.upstream_health.set_up(dead_a, false);
    state.upstream_health.set_up(dead_b, false);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st = state.clone();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let st = st.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let st = st.clone();
                    async move { handle_request(req, peer, st, None).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri("/")
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}

async fn spawn_proxy(cfg: SedatConfig) -> std::net::SocketAddr {
    let state = ProxyState::new(cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, peer) = listener.accept().await.unwrap();
            let st = state.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req| {
                    let st = st.clone();
                    async move { handle_request(req, peer, st, None).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    addr
}

async fn get_path(proxy: std::net::SocketAddr, path: &str) -> String {
    let stream = tokio::net::TcpStream::connect(proxy).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = Request::builder()
        .uri(path)
        .header("host", "localhost")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test]
async fn prefix_is_stripped_by_default_and_kept_when_disabled() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = up.accept().await.unwrap();
            let io = TokioIo::new(s);
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(io, service_fn(mock_upstream))
                    .await;
            });
        }
    });

    let mut stripped = test_config(&format!("http://{up_addr}"));
    stripped.routes.hosts[0].paths[0].prefix = "/api/".into();
    let proxy = spawn_proxy(stripped).await;
    let body = get_path(proxy, "/api/v1?x=1").await;
    assert!(body.contains("path=/v1"), "{body}");

    let mut kept = test_config(&format!("http://{up_addr}"));
    kept.routes.hosts[0].paths[0].prefix = "/api/".into();
    kept.routes.hosts[0].paths[0].strip_prefix = false;
    let proxy = spawn_proxy(kept).await;
    let body = get_path(proxy, "/api/v1?x=1").await;
    assert!(body.contains("path=/api/v1"), "{body}");
}

#[tokio::test]
async fn route_can_disable_outbound_proxy_header() {
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
    let seen_up = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = up.accept().await.unwrap();
            let seen = seen_up.clone();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = vec![0u8; 64];
                let n = s.read(&mut buf).await.unwrap_or(0);
                *seen.lock().unwrap() = buf[..n].to_vec();
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let mut cfg = test_config(&format!("http://{up_addr}"));
    cfg.proxy_protocol.outbound = "v2".into();
    cfg.routes.hosts[0].paths[0].proxy_protocol_outbound = "off".into();
    let proxy = spawn_proxy(cfg).await;
    let _ = get_path(proxy, "/hello").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let head = seen.lock().unwrap().clone();
    assert!(
        head.starts_with(b"GET "),
        "route override must suppress the binary PROXY header, got {head:?}"
    );

    let mut cfg = test_config(&format!("http://{up_addr}"));
    cfg.proxy_protocol.outbound = "off".into();
    cfg.routes.hosts[0].paths[0].proxy_protocol_outbound = "v2".into();
    let proxy = spawn_proxy(cfg).await;
    let _ = get_path(proxy, "/hello").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let head = seen.lock().unwrap().clone();
    assert!(
        head.starts_with(sedat::proxy::PROXY_V2_SIG),
        "route override must send PROXY v2, got {head:?}"
    );
}
