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

## Architecture Decision Records

## ADR-001: HTTP stack = tokio + hyper (not Pingora)

- **Status:** Accepted
- **Context:** Need minimal, rustls-friendly proxy with full control and future HTTP/3.
- **Decision:** Use tokio + hyper 1.x + h2; later quinn/h3 behind a feature flag.
- **Avoid:** Early commitment to Pingora (heavy, rustls experimental, H3 incomplete).

## ADR-002: TLS = rustls, 1.2 + 1.3 only

- **Status:** Accepted (amended by ADR-011)
- **Decision:** rustls with TLS 1.2/1.3 (prefer 1.3). No OpenSSL hard dependency.
- **Avoid:** TLS 1.0/1.1, SSLv2/3.

## ADR-011: Crypto provider = aws-lc-rs (hybrid PQ KEX)

- **Status:** Accepted (v0.1.46)
- **Context:** Industry default for TLS 1.3 hybrid KEX is `X25519MLKEM768`
  (harvest-now-decrypt-later mitigation). rustls exposes this via **aws-lc-rs**,
  not `ring`. Leaf certificates remain classical (ECDSA/RSA) until LE PQ-auth.
- **Decision:** Process-wide `rustls::crypto::aws_lc_rs::default_provider()`;
  Cargo features on rustls / hyper-rustls / instant-acme / rcgen use `aws-lc-rs`.
  Build requires **cmake**. Selftest check `tls_pq_kx` asserts hybrid group.
- **Avoid:** Staying on `ring` without PQ; waiting for LE PQ *certificates*
  before enabling PQ *key exchange*.

## ADR-003: Certificates via ACME DNS-01 (instant-acme)

- **Status:** Accepted
- **Decision:** DNS-01 with `instant-acme`; staging default in dev; persist account; renew ~30d.
- **Avoid:** Manual-only cert ops; HTTP-01 as sole method.

## ADR-004: OCSP not an operational hard dependency

- **Status:** Accepted
- **Context:** Let’s Encrypt OCSP sunset; empty staples common.
- **Decision:** Do not require OCSP stapling for “secure” posture.

## ADR-005: Client IP via PROXY Protocol v2 + trust allowlist

- **Status:** Accepted
- **Decision:** Outbound PROXY v2 to Seda; inbound PROXY default off + CIDR allowlist.
- **Avoid:** Blind `X-Forwarded-For`; accepting PROXY from arbitrary clients.

## ADR-006: TOML config, hidden active copy, fail-closed

- **Status:** Accepted
- **Decision:** Same philosophy as Seda: active hidden copy, line+reason errors, `--resetconfig`, schema version.
- **Avoid:** YAML ambiguity; silent defaults on parse failure.

## ADR-007: Privilege drop + systemd / Docker hardening

- **Status:** Accepted
- **Decision:** Bind → drop user; systemd notify+watchdog; Docker cap_drop / no-new-privileges / read-only where possible.
- **Avoid:** Running as root permanently.

## ADR-008: Non-blocking logging

- **Status:** Accepted
- **Decision:** tracing + bounded async channel; overflow drops, never blocks request path.

## ADR-009: HTTP/3 behind feature/config flag

- **Status:** Accepted
- **Decision:** `features = ["http3"]` and `experimental.h3`; h1/h2 remain primary.

## ADR-010: Single binary with embedded docs

- **Status:** Accepted
- **Decision:** Embed `/sedat` and `/seda` docs; default 404 page; no runtime asset server required.

## ADR-012: SemVer until ACME trust qualification

- **Status:** Accepted (0.3.x)
- **Context:** `0.3.0` absorbed the always-on TLS / boot-order / OPSEC-default
  break. ACME trust profiles remain a development candidate, not a release gate.
- **Decision:** Until the ACME/TLS qualification in [STATUS.md](STATUS.md) and
  [ACME_TRUST_PROFILES.md](ACME_TRUST_PROFILES.md) is closed, ship operational
  fixes and documentation as **patch** releases (`0.3.x`). Use **minor** only for
  clearly compatible feature additions. Reserve **major** for intentional breaks
  (config schema, trust defaults, remove of a public behavior).
- **DNS-01 ops default:** Primary challenge path is `dns_provider = "file"`
  (TXT into own zone files). Cloudflare and webhook stay optional second paths.
  Repo default keeps `acme.enabled = false` until an operator opts in.
