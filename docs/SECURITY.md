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

## Security

## Principles

- **Fail-closed:** invalid config / untrusted PROXY / unknown Host → reject.
- **Least privilege:** bind then drop; optional Landlock / seccomp-BPF after drop (Linux).
- **Explicit trust:** PROXY and admin paths require allowlists / socket ACLs.
- **Memory-safe TLS:** rustls only; TLS 1.2 and 1.3 (prefer 1.3).

## Threat model

Full write-up: **[THREAT_MODEL.md](THREAT_MODEL.md)** (assets, trust boundaries, attack IDs T1–T12, test mapping).

| Threat | Mitigation |
|--------|------------|
| Config injection / bad reload | Fail-closed; line+reason; previous active kept; **security-diff audit** on successful reload |
| PROXY spoofing | Outbound PROXY to Seda; inbound PROXY default off + CIDR allowlist; untrusted PROXY frames dropped; optional **PP2-over-TLS** (`inbound_placement = "after_tls"`) |
| Domain fronting | SNI ↔ Host consistency check |
| Request smuggling | Reject CL+TE; strict header parsing; reject absolute-URI tricks; size caps |
| Slowloris / header bomb | Request timeout on connections; header count/size caps |
| HTTP/2 CONTINUATION / HPACK bomb | hyper limits + size caps; negative corpus `tests/h2_attack_corpus.rs` |
| Edge DoS | Token-bucket per verified client IP; connection limits; temporary IP ban after strike series |
| Upstream DNS rebinding / SSRF-ish redirect | Optional per-route `upstream_allowlist` pin (IP/CIDR/hostname; cached re-resolve; fail-closed) |
| Spoofed / unauthenticated upstream peer | Optional HTTPS + mTLS client cert (`upstream_mtls_*`, default off) |
| Privilege / RCE blast radius | Drop after bind; **Landlock + seccomp-BPF** (`[hardening]`, Linux `auto`) |
| Log blocking | Async bounded channel; drop+metric on overflow |
| Cert loss on renew fail | Hot-swap; keep previous cert on ACME failure |
| Mass-renewal stampedes | Optional ACME ARI windows (RFC 9773); expiry fallback |
| Admin exposure | Unix socket `0600` default, or `0660` + `server.admin_group`; optional capability token (`AUTH`); no public HTTP admin |
| Metrics exposure | Admin socket / optional **loopback-only** sidecar; never public control plane |
| Schema surprise upgrades | Exact `schema_version`; migrate helper fail-closed |

Automated negative tests: `tests/attack_hygiene.rs`, `tests/h2_attack_corpus.rs`, `tests/h3_attack_corpus.rs` (`--features http3`). Manual scripts: `examples/hardening/`.

## TLS policy

- Protocols: **TLS 1.2 and 1.3 only** (1.3 preferred).
- No TLS 1.0/1.1, SSLv2/3.
- Certificates: ACME **DNS-01** (staging default in dev; production explicit). Local CA: **Pebble** via Compose profile `acme` (CI job issues without LE network). Guide: **[ACME_DNS01.md](ACME_DNS01.md)** (single host + apex/wildcard).
- **Post-quantum:** Hybrid KEX **`X25519MLKEM768`** via rustls **`aws-lc-rs`** (TLS 1.3) with classical leaf certs; LE PQ *certificates* later (MTCs ~2027). Selftest: `tls_pq_kx`. Details: **[PQC.md](PQC.md)**.
- OCSP stapling: **not** a hard operational dependency (LE OCSP sunset).
- Port 80: HTTPS redirect only (DNS-01 does not need HTTP-01).
- PEM parse path uses **`rustls-pki-types` `PemObject`** (not the unmaintained `rustls-pemfile` crate).

## Dependency hygiene

- Prefer **maintained** crates for crypto, TLS, time, and trust anchors; unmaintained security-adjacent crates are not acceptable.
- Wall-clock / RFC 3339: **`jiff`** (not `chrono`).
- Public CA store: **`webpki-roots` 1.x** (current Mozilla CCADB snapshot).
- Gate releases with `cargo deny` / `cargo audit` before bumping the patch version; fix advisories in-tree rather than shipping known-unmaintained deps.

## PROXY Protocol

- **Outbound to Seda:** PROXY v2 recommended (v1 optional).
- **Inbound from clients/LB:** default **disabled**. Enable only with `proxy_protocol.inbound_allowlist` CIDRs. Empty allowlist + enabled → validation error. PROXY signatures from untrusted peers are **dropped** (JSONL `proxy_reject`, P11.3).
- **Placement:** `inbound_placement = "before_tls"` (default) or `"after_tls"` (PP2 over TLS). With `after_tls`, plaintext PROXY framing is rejected; only post-handshake PROXY is trusted.
- Seda / Mock-Seda must listen on localhost/private net and trust only SeDat.

## Hardening (Linux)

```toml
[hardening]
landlock = "auto"   # auto | off | required
seccomp = "auto"    # auto | off | required  (BPF allowlist; auto→NO_NEW_PRIVS fallback)
```

Applied **after** privilege drop. Unsupported kernels: `auto` skips; `required` fails closed.

## Browser security headers

SeDat injects edge-owned response headers (default **on**). Values are configurable under `[security_headers]`; empty string omits a header. When enabled, SeDat **overwrites** upstream so the edge policy cannot be weakened.

*Herkunft:* Die Lücke (CSP / HSTS / Permissions-Policy / Referrer-Policy sowie
danach feste Header je Route) wurde in einer **Claude**-Review (Anthropic)
angemerkt und in v0.2.1 / v0.2.2 umgesetzt.

| Header | Default | Notes |
|--------|---------|--------|
| `Content-Security-Policy` | restrictive `default-src 'self'` (+ inline styles) | Tighten `script-src` / CDN hosts per app |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | **TLS responses only** |
| `Permissions-Policy` | common powerful features disabled | |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | |

Disable entirely with `security_headers.enabled = false`. See [CONFIG.md](CONFIG.md).

**Per-route fixed headers:** each path may set `response_headers = [{ name, value }, …]` (max 32). Applied **after** global `[security_headers]` so a route can tighten CSP or add `Cache-Control` / custom headers. Hop-by-hop names (`Transfer-Encoding`, `Connection`, …) are rejected at validation.

**Per-route limits (v0.2.7):** optional `max_body_bytes`, `request_timeout_secs`, `response_timeout_secs` on a path (omit = `[limits]`). Timeouts → **504**.

**Per-route client net filter (v0.2.8):** `client_allowlist` / `client_denylist` (IP/CIDR). Deny first; non-empty allow without match → **403**. Not an attack-ban trigger. IPv4-mapped IPv6 peers are canonicalized (v0.2.9).

**Streaming (v0.2.9):** `max_response_body_bytes = 0` disables the response size cap; `response_idle_timeout_secs` bounds idle gaps on upstream body reads.

**Upstream pools (v0.2.10):** `upstreams` + `upstream_policy` (`first`/`rr`/`random`); shared pin allowlist. Health probes skip down members (all down → **503**). Retries only for allowlisted methods on connect/IO/timeout/TLS and upstream 502/503/504 before any client body bytes.

**Per-route rate limit (v0.2.11):** optional `rate_limit_per_ip` / `rate_limit_burst` on a path (after global `[limits]`). Own bucket per `host+prefix+IP`; **429** (`route_rate_limit`), no separate ban strikes.

**Passive upstream health (v0.2.11):** real forward outcomes (connect/IO/timeout/TLS/gateway) feed the same member state as active probes (`upstream_health_passive`, default on; fail/recover thresholds).

## Rate limits & hygiene

- Token bucket per client IP (after TLS / inbound PROXY rewrite, before expensive proxy work).
- **Temporary IP ban (P10.3 / P11.1 / P12.2 / P12.6):** after `ban_after_rate_limit_strikes` consecutive denials (default 20), ban for `ban_duration_secs` (default 60) → **403** until expiry. Default **sliding**: hits while banned refresh TTL (`ban_extend_while_banned = true`). Set strikes to `0` to disable bans. Ban/extend/unban logged + optional JSONL (`ip_ban` / `ip_ban_extend` / `ip_unban`); admin `bans` / `unban <ip>` for ops clear (`admin_unban`). Optional **replica share** via HMAC JSON file (`ban_share_path` + secret; max expiry wins).
- **Fail2ban-like attack ban (v0.2.5):** `ban_on_attack_strikes` (default **1**) bans after consecutive attack-class denials (smuggling, header bomb, path traversal, Host/SNI mismatch). Same TTL / extend / share / admin `unban` as rate bans. Multi-process naming: [MULTI_INSTANCE.md](MULTI_INSTANCE.md).
- Caps: connections, request line, header count/size, body size.
- Unknown Host: reject (default).

## Admin / metrics / health

- Control plane: Unix admin socket — `status`, `health`, `metrics`, `reload`, `cert`, `selftest` (+ `AUTH` when token configured).
- Socket ACL: owner `0600`, or `0660` when `server.admin_group` is set.
- **Admin token (P10.4 / P12.1 / P12.3):** when `SEDAT_ADMIN_TOKEN` / `admin_token_file` / `admin_token` is set, require `AUTH <token>` on the Unix socket (constant-time verify) and `Authorization: Bearer <token>` on the loopback metrics sidecar. Empty token = FS ACL / loopback-only (document as weak for production). Failed auth audited as `admin_auth_fail` / `metrics_auth_fail`. Hot-rotate via `reload-token` with dual-token overlap (`admin_token_overlap_secs`); refuse reloads that would clear auth (fail-closed); audit `admin_token_reload`.
- Optional `server.metrics_listen = "127.0.0.1:9090"` loopback Prometheus sidecar (`GET /metrics`).
- Scrape without sidecar: `scripts/prometheus_admin_scrape.sh` (pass token via `SEDAT_ADMIN_TOKEN` if required).
- **Never** expose SeDat metrics/health as a public HTTP control plane.

## Logging

Non-blocking `tracing` writer with bounded channel. Overflow: drop events and increment metric — never block the request path.

Reload audit target: `sedat::audit` (trust-boundary key diffs).

**Request-ID (P10.1 / P11.2):** by default SeDat generates or reuses a sanitized `x-request-id`, forwards it on the upstream HTTP request **after** PROXY framing, echoes it to the client (including early denials such as pre-hyper 400/431), and logs `request_id`. Invalid inbound ids are replaced (request continues). Disable with `logging.request_id = false`. Correlation uses the HTTP header, not a PROXY v2 TLV.

**JSONL audit (P10.2 / E5 / P12.4):** optional `logging.audit_jsonl` append-only file (default **off**). Records `config_reload` diffs and `proxy_deny` events; denials include `request_id` when available. Never blocks the request path (drop on lock contention). Rotates by size (`audit_jsonl_max_bytes`) and optionally by age (`audit_jsonl_max_age_secs`, default off).

## Checklist (P09)

- [x] Landlock after drop (`auto`)
- [x] Seccomp-BPF allowlist (P10.9) — see [phases/P10_09_seccomp_bpf.md](phases/P10_09_seccomp_bpf.md)
- [x] Prometheus via admin + optional loopback sidecar
- [x] Pebble CI issuance (`pebble-issue` workflow / compose)
- [x] HTTP/2 Continuations corpus
- [x] Admin group ACL (`0660`)
- [x] PROXY after TLS mode
- [x] Config-diff audit on reload

## Checklist (P10)

- [x] Request-ID across PROXY (`x-request-id` HTTP header after framing)
- [x] JSONL audit sink (E5)
- [x] Temporary IP bans after rate-limit series
- [x] Admin capability tokens (E4)
- [x] Admin selftest (E6)
- [x] Upstream IP pin (E3)
- [x] Optional upstream mTLS (P10.7) — default off; see [phases/P10_07_upstream_mtls.md](phases/P10_07_upstream_mtls.md)
- [x] ACME ARI (P10.8) — prefer CA windows, expiry fallback; see [phases/P10_08_acme_ari.md](phases/P10_08_acme_ari.md)
- [x] systemd / cgroup MemoryMax (P10.10) — see [phases/P10_10_systemd_memory.md](phases/P10_10_systemd_memory.md)

## Reporting

Security issues: prefer private disclosure to the maintainer; do not open public issues with exploit details until patched.
