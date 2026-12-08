# SeDat — Sovereign European Application Platform

SeDat is the edge component of the **Sovereign European Application Platform**:
a minimal, high-security reverse proxy written in Rust.

- TLS termination (rustls 1.2/1.3)
- ACME DNS-01 certificates
- HTTP/1.1, HTTP/2, optional HTTP/3
- PROXY Protocol v2 to Seda
- Fail-closed TOML configuration

See the repository documentation under `docs/`.
