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
- **Least privilege:** bind all sockets synchronously, then drop privileges and install Landlock + Seccomp-BPF while still single-threaded (Linux).
- **Explicit trust:** PROXY and admin paths require allowlists / socket ACLs / optional tokens.
- **Memory-safe TLS:** rustls + `aws-lc-rs` only; TLS 1.2 and 1.3 (prefer 1.3).

## Threat model

Full write-up: **[THREAT_MODEL.md](THREAT_MODEL.md)** (assets, trust boundaries, attack IDs T1–T18, test mapping).

| Threat | Mitigation |
|--------|------------|
| Config injection / bad reload | Fail-closed; line+reason; previous active kept; **security-diff audit** on successful reload |
| PROXY spoofing | Outbound PROXY to Seda; inbound PROXY default off + CIDR allowlist; untrusted PROXY frames dropped; optional **PP2-over-TLS** (`inbound_placement = "after_tls"`) |
| Domain fronting | SNI ↔ Host consistency check (`421`) |
| Request smuggling | Reject CL+TE & conflicting duplicate CL; strict header parsing; reject absolute-URI tricks; size caps |
| Slowloris / header bomb | Request & header-read timeouts; header count/size caps (`431`) |
| HTTP/2 CONTINUATION / HPACK bomb | hyper limits + size caps; negative corpus `tests/h2_attack_corpus.rs` |
| Edge DoS | Token-bucket per verified client IP; connection limits; temporary IP ban after strike series |
| Upstream DNS rebinding / SSRF-ish redirect | Optional per-route `upstream_allowlist` pin (IP/CIDR/hostname; cached re-resolve; fail-closed) |
| Spoofed / unauthenticated upstream peer | Optional HTTPS + mTLS client cert (`upstream_mtls_*`, default off) |
| Privilege / RCE blast radius | Drop after bind; **Landlock + seccomp-BPF** (`[hardening]`, Linux `auto`) before starting Tokio workers |
| Log blocking | Async bounded channel; drop+metric on overflow |
| Cert loss on renew fail | Hot-swap; keep previous cert on ACME failure |
| Mass-renewal stampedes | Optional ACME ARI windows (RFC 9773); expiry fallback |
| Admin exposure | Unix socket `0600` default, or `0660` + `server.admin_group` (fail-closed ACL); optional capability token (`AUTH`); 4 KiB line cap, 30 s idle timeout, 5-failure lockout; no public HTTP admin |
| Metrics exposure | Admin socket / optional **loopback-only** sidecar with `Host`-header DNS-rebinding check; never public control plane |
| Schema surprise upgrades | Exact `schema_version`; migrate helper fail-closed |

Automated negative tests: `tests/attack_hygiene.rs`, `tests/h2_attack_corpus.rs`, `tests/h3_attack_corpus.rs` (`--features http3`). Manual scripts: `examples/hardening/`.

## TLS policy

- Protocols: **TLS 1.2 and 1.3 only** (1.3 preferred; TLS 1.3-only when `tls.require_pq_kex = true`).
- No TLS 1.0/1.1, SSLv2/3.
- Certificates: ACME **DNS-01** when enabled (`acme.enabled` default **false**). Primary path **`file`** (TXT into own zone files); Cloudflare/webhook optional. Staging directory first; production explicit. Private-CA lab gate: `scripts/ci_pebble_issue.sh` ([ACME_TRUST_PROFILES.md](ACME_TRUST_PROFILES.md)). Guide: **[ACME_DNS01.md](ACME_DNS01.md)**.
- **Post-quantum:** Hybrid KEX **`X25519MLKEM768`** via rustls **`aws-lc-rs`** (TLS 1.3) with classical leaf certs; LE PQ *certificates* later (MTCs ~2027). Selftest: `tls_pq_kx`. Details: **[PQC.md](PQC.md)**.
- **SNI passthrough:** `[[passthrough]]` copies TCP after the ClientHello and does not terminate TLS. `require_pq_kex`, security headers, and HTTP limits do not apply to those names. IP bans, rate limits, and the upstream pin still do. Empty table leaves the accept path unchanged.
- OCSP stapling: **not** a hard operational dependency (LE OCSP sunset).
- Port 80: HTTPS redirect only for configured hosts (DNS-01 does not need HTTP-01).
- PEM parse path uses **`rustls-pki-types` `PemObject`** (not the unmaintained `rustls-pemfile` crate).

## Dependency hygiene

- Prefer **maintained** crates for crypto, TLS, time, and trust anchors; unmaintained security-adjacent crates are not acceptable.
- Wall-clock / RFC 3339: **`jiff`** (not `chrono`).
- Public CA store: **`webpki-roots` 1.x** (current Mozilla CCADB snapshot).
- All TLS/QUIC crates (including `quinn`) share a single crypto provider (`aws-lc-rs`).
- Gate releases with `cargo deny` / `cargo audit` before tagging; fix advisories in-tree rather than shipping known-unmaintained deps.

## PROXY Protocol

- **Outbound to Seda:** PROXY v2 recommended (v1 optional).
- **Inbound from clients/LB:** default **disabled**. Enable only with `proxy_protocol.inbound_allowlist` CIDRs. Empty allowlist + enabled → validation error. PROXY signatures from untrusted peers are **dropped** (JSONL `proxy_reject` + Prometheus counter).
- **Placement:** `inbound_placement = "before_tls"` (default) or `"after_tls"` (PP2 over TLS). With `after_tls`, plaintext PROXY framing is rejected; only post-handshake PROXY is trusted.
- Seda / Mock-Seda must listen on localhost/private net and trust only SeDat.

## Hardening (Linux)

```toml
[hardening]
landlock = "auto"   # auto | off | required
seccomp = "auto"    # auto | off | required  (BPF allowlist; auto→NO_NEW_PRIVS fallback)
```

Applied **after** socket bind and privilege drop, while still single-threaded. Unsupported kernels: `auto` skips; `required` fails closed. Runtime state is visible via `selftest` (`hardening_runtime`).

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

- **Per-route fixed headers:** `response_headers = [{ name, value }, …]` (max 32). Applied **after** global `[security_headers]`; hop-by-hop headers rejected at validation.
- **Per-route limits & streaming:** `max_body_bytes`, `max_response_body_bytes` (`0` = unlimited for SSE/streams), `request_timeout_secs`, `response_timeout_secs`, `response_idle_timeout_secs` (timeouts → **504**).
- **Per-route client net filter:** `client_allowlist` / `client_denylist` (IP/CIDR, canonical IPv4-mapped IPv6; deny first → **403**; not an attack-ban trigger).
- **Upstream pools, health & retry:** `upstreams` + `upstream_policy` (`first`/`rr`/`random`), active probes + passive outcome tracking (all down → **503**), idempotent retries before client body streaming.
- **Per-route rate limit:** optional `rate_limit_per_ip` / `rate_limit_burst` on a path (**429**, separate from global ban strikes).

## Rate limits & IP bans

- Token bucket per verified client IP (after TLS / inbound PROXY rewrite, before expensive proxy work).
- **Temporary IP ban:** after `ban_after_rate_limit_strikes` consecutive denials (default 20), or `ban_on_attack_strikes` (default **1**) attack-class denials (smuggling, header bomb, path traversal, Host/SNI mismatch with a name that is not configured), ban for `ban_duration_secs` (default 60) → **403** until expiry. Default **sliding**: hits while banned refresh TTL (`ban_extend_while_banned = true`). Set strikes to `0` to disable.
- **Reused browser connections do not ban:** when SNI and Host differ but SeDat serves both names (SNI is a `[[routes.hosts]]` name, Host is a route or `[[passthrough]]` name), the request is refused with **421** and logged as `misdirected_known_host`, without a strike. Browsers reuse an HTTP/2 or HTTP/3 connection when the certificate covers both names (RFC 9113 §9.1.1) and retry after 421. The global rate limit still applies.
- Audited as `ip_ban` / `ip_ban_extend` / `ip_unban`; admin `bans` / `unban <ip>` for manual clearing (`admin_unban`). Optional cross-instance **Ban-Share** via `flock`-serialized HMAC JSON file ([MULTI_INSTANCE.md](MULTI_INSTANCE.md)).

## Admin / metrics / health

- Control plane: Unix admin socket — `status`, `health`, `ready`, `metrics`, `upstreams`, `reload`, `reload-token`, `cert`, `selftest [json]`, `bans`, `unban <ip>` (+ `AUTH` when token configured). Enforces 4 KiB line limit, 30 s idle timeout, and disconnect after 5 failed `AUTH` attempts.
- Socket ACL: owner `0600`, or `0660` when `server.admin_group` is set (fail-closed: removes socket and refuses startup if ACL fails).
- **Admin token:** when `SEDAT_ADMIN_TOKEN` / `admin_token_file` / `admin_token` is set, require `AUTH <token>` on the Unix socket (constant-time verify) and `Authorization: Bearer <token>` on the loopback metrics sidecar. Hot-rotate via `reload-token` with dual-token overlap (`admin_token_overlap_secs`); refuse reloads that would clear auth (fail-closed).
- Optional `server.metrics_listen = "127.0.0.1:9090"` loopback Prometheus sidecar (`GET /metrics`), with loopback peer + `Host`-header DNS-rebinding check (`403`).
- Scrape without sidecar: `scripts/prometheus_admin_scrape.sh` (pass token via `SEDAT_ADMIN_TOKEN` if required).
- **Never** expose SeDat metrics/health as a public HTTP control plane.

## Logging & Audit

- Non-blocking `tracing` writer with bounded channel. Overflow drops events — never blocks the request path.
- Reload audit target: `sedat::audit` (trust-boundary key diffs).
- **Request-ID:** generates or reuses a sanitized `x-request-id`, forwards it on the upstream HTTP request **after** PROXY framing, echoes it to the client (including early 400/431 denials), and logs `request_id`.
- **JSONL audit:** optional `logging.audit_jsonl` append-only file (default **off**), size- and age-rotated, never blocks the request path (`sedat_audit_dropped_total` tracks drops).

## Reporting

Security issues: prefer private disclosure to the maintainer (<preier@ppc.at>); do not open public issues with exploit details until patched.
