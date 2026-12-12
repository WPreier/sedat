<!--
Copyright 2026 Wolfgang Preier

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
-->
# SeDat — Sovereign European Application Platform

**Hersteller:** Ing. Wolfgang Preier · Penguin Power Communication ·
Sportplatzgasse 3, 7441 Pilgersdorf, Austria · Tel. +43 664 8585826 ·
preier@ppc.at · https://ppc.at  
**Co-Autor:** Cursor (Auto / Composer)  
**Lizenz:** Apache License 2.0 (`Apache-2.0`)

**SeDat** (türkisch: „der Rechtschaffene“) ist die Edge-Komponente der
**Sovereign European Application Platform**: ein minimaler, sicherheitsgehärteter
Reverse-Proxy in Rust vor [Seda](https://github.com/WPreier/seda).

## Kernfunktionen

- **TLS & PQC:** rustls + `aws-lc-rs` (TLS 1.2/1.3, hybrider Post-Quantum Key Exchange `X25519MLKEM768`, optional erzwingbar via `tls.require_pq_kex`).
- **Zertifikate:** ACME DNS-01 (`file`, Cloudflare, Webhook) mit RFC 9773 ARI und Hot-Swap ohne Neustart.
- **Protokolle:** HTTP/1.1, HTTP/2 sowie optional HTTP/3 (QUIC, Feature `http3`), PROXY Protocol v2 zum Backend (Inbound PROXY fail-closed per CIDR-Allowlist).
- **Routing & Schutz:** Virtual-Host- und Prefix-Routing, Upstream-Pools mit aktivem/passivem Health-Check und Retry, optionales Upstream-mTLS & IP-Pinning, Browser-Sicherheitsheader, Rate-Limits, temporäre IP-Sperren inkl. HMAC-Ban-Share.
- **Härtung & Betrieb:** Fail-closed TOML-Konfiguration (`0600` aktive Kopie), Privilege-Drop, Linux Landlock & Seccomp-BPF, Unix-Admin-Socket (`selftest`, `ready`, `reload`, `bans`), optionaler Loopback-Prometheus-Sidecar, JSONL-Audit.

Dokumentation & Quellcode: <https://github.com/WPreier/sedat>
