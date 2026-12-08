# SeDat — Sovereign European Application Platform

SeDat is the edge component of the **Sovereign European Application Platform**:
a minimal, high-security reverse proxy written in Rust.

**Manufacturer:** Ing. Wolfgang Preier, Penguin Power Communication,
Sportplatzgasse 3, 7441 Pilgersdorf, Austria · +43 664 8585826 ·
preier@ppc.at · https://ppc.at  

**Co-author:** Cursor (Auto / Composer)

- TLS termination (rustls 1.2/1.3)
- ACME DNS-01 certificates
- HTTP/1.1, HTTP/2, optional HTTP/3
- PROXY Protocol v2 to Seda
- Fail-closed TOML configuration

See the repository documentation under `docs/`.
