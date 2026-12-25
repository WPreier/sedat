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

## Threat Model

Detailed companion to the abridged table in [SECURITY.md](SECURITY.md). Fail-closed defaults are mandatory; enabling trust (inbound PROXY, admin socket access, ACME production) must be explicit.

## Assets

| Asset | Why it matters |
|-------|----------------|
| TLS private keys / ACME account | Impersonation of served names |
| Active config (`.sedat.active.toml`) | Routing, trust boundaries, limits |
| Admin Unix socket | Reload, status, cert metadata |
| Client IP integrity (rate-limit / logs / outbound PROXY) | Spoofing bypasses edge controls |
| Upstream Seda / Mock-Seda | Origin content; must not be internet-reachable |

## Trust boundaries

```text
[Internet clients] --untrusted--> (public :80/:443)
                                      |
                                   SeDat edge
                                      |
         +----------------------------+----------------------------+
         |                            |                            |
   Admin Unix socket           Outbound PROXY v2              ACME DNS-01
   (0600/0660+group)           to Seda (private net)          (provider API)
   optional loopback metrics
```

1. **Public listeners** – all clients untrusted.
2. **Admin socket** – filesystem ACL (`0600` or `0660`+group); optional capability token (`AUTH`); no HTTP admin on public listeners.
3. **Inbound PROXY** – default **off**. When enabled, only allowlisted CIDRs may send PROXY; others are dropped. With `after_tls`, plaintext PROXY is rejected.
4. **Upstream** – SeDat is the sole trusted PROXY source; Mock-Seda/Seda enforce their own trust CIDRs.
5. **Sandbox** – after drop, Landlock + seccomp-BPF reduce RCE blast radius (Linux `auto`).

## Abuse cases & tests

| ID | Attack | Mitigation | Automated coverage |
|----|--------|------------|--------------------|
| T1 | PROXY injection (spoofed client IP) | Inbound PROXY off by default; untrusted PROXY frames rejected | `tests/attack_hygiene.rs` |
| T2 | Slowloris / slow headers | Connection request timeout on accept loops | `tests/attack_hygiene.rs`, `examples/hardening/slow_read.py` |
| T3 | Header bomb | `max_header_bytes` / `max_headers` → 431 | `tests/attack_hygiene.rs`, `examples/hardening/header_flood.py` |
| T4 | Request smuggling (CL+TE) | Explicit reject; hyper parse hygiene; TE stripped on forward | `tests/attack_hygiene.rs` |
| T5 | Absolute-URI / Host mismatch | 400 Bad Request | `tests/attack_hygiene.rs` |
| T6 | Domain fronting (SNI≠Host) | 421 on TLS path; attack strike unless both names are configured | `tests/sni_mismatch_ban.rs`, `src/proxy` |
| T7 | Config downgrade / unknown schema | `schema_version` exact match; `migrate_toml` fail-closed | `src/config/migrate.rs` |
| T8 | Bad reload | Previous active config retained | `src/config` unit tests |
| T9 | Public metrics/admin HTTP | No built-in `/metrics`/`/health` control plane; loopback-only sidecar | `tests/attack_hygiene.rs`, admin metrics |
| T10 | Privilege persistence / RCE blast | Drop after bind; Landlock + seccomp-BPF | `src/hardening` |
| T11 | HTTP/2 CONTINUATION / HPACK bomb | Caps + hyper; negative corpus | `tests/h2_attack_corpus.rs` |
| T12 | Plaintext PROXY when PP2-over-TLS expected | `inbound_placement=after_tls` rejects plaintext PROXY | `tests/attack_hygiene.rs` |
| T13 | Sustained per-IP flood after burst | Temporary IP ban after consecutive rate-limit strikes (`403` until TTL); sliding extend on continued hits (P12.2) | `tests/ip_ban.rs`, `src/limits` |
| T14 | Admin socket abuse after ACL bypass | Optional `AUTH` token (constant-time); failed auth audited | `src/admin` |
| T15 | Upstream DNS rebinding / unexpected peer | Optional `upstream_allowlist` pin; fail-closed connect | `tests/upstream_pin.rs` |
| T16 | Spoofed / unauthenticated upstream | Optional HTTPS + mTLS (`upstream_mtls_*`, default off) | `tests/upstream_mtls.rs` |
| T17 | Mass ACME renewal stampedes | Prefer ARI windows; expiry fallback (`renew_days_before`) | `tests/acme_ari.rs` |
| T18 | Host resource exhaustion via proxy | systemd `MemoryMax`/`TasksMax`/`LimitNOFILE`; Docker mem/pids | `deploy/sedat.service`, `tests/systemd_unit.rs` |
| T19 | Blind splice of a passthrough name | Exact SNI only; loopback or pinned upstream; no WAF or header policy on that name; ClientHello capped at 16 KiB / 5 s; miss stays on the terminating path | `tests/passthrough.rs` |

## PROXY Protocol policy (detail)

- **Outbound (to Seda):** `proxy_protocol.outbound = "v2"` recommended.
- **Inbound (from LB/clients):** `inbound_enabled = false` by default.
  - If a PROXY v1/v2 signature is seen while disabled or from a non-allowlisted peer → **connection dropped** (fail-closed).
  - Enabling inbound without CIDRs fails validation.
  - `inbound_placement = "after_tls"`: parse PROXY only after TLS handshake; plaintext PROXY injection is rejected.
- **Mock-Seda** (`deploy/mock-seda/server.py`) independently rejects PROXY from non-`TRUST_CIDRS` peers with HTTP 403.

## Metrics & health

| Channel | Allowed |
|---------|---------|
| Admin socket commands `health` (liveness), `ready` (readiness; fails on restart-only drift — P17.1), `metrics`, `status` | Yes |
| Loopback-only sidecar (`server.metrics_listen`) | Yes (validated loopback) |
| `scripts/prometheus_admin_scrape.sh` | Yes |
| Public HTTP `/metrics`, `/health` as SeDat control plane | **No** |

## Schema upgrades

See [CONFIG.md](CONFIG.md) and `sedat --migrate-config`. Unknown `schema_version` values refuse to load.

## Residual risks / non-goals

Current gap list: [STATUS.md](STATUS.md).

- Seccomp-BPF allowlist: [phases/P10_09_seccomp_bpf.md](phases/P10_09_seccomp_bpf.md).
- Optional upstream mTLS: [phases/P10_07_upstream_mtls.md](phases/P10_07_upstream_mtls.md). Config signing (E9) stays rejected.
- HTTP/3 is off unless the binary is built with `http3` and `experimental.h3` is set. QUIC flood corpus: [phases/P13_01_e8_h3_corpus.md](phases/P13_01_e8_h3_corpus.md).
- `tls.require_pq_kex` is a key-exchange policy (`X25519MLKEM768`, TLS 1.3 only). It is not post-quantum certificate authentication.
- Bans replicate only through the shared HMAC ban file ([MULTI_INSTANCE.md](MULTI_INSTANCE.md)). Instances that do not share that file keep separate bans. Behind a load balancer without ban-share, enforce bans on the balancer.
- Listen addresses, Landlock/seccomp, `metrics_listen`, `experimental.h3`, `tls.require_pq_kex`, and enabling ACME when no renewal loop was started at boot still need a process restart.
