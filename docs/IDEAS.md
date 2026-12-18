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

## Ideas & open questions

Items here are **not** blockers unless promoted into a roadmap (`ROADMAP_P*.md`).

## Adopted / done (P09–P10)

See [ROADMAP_P09.md](ROADMAP_P09.md) and [ROADMAP_P10.md](ROADMAP_P10.md). Highlights:

- Admin Unix socket, Landlock, seccomp-BPF, PROXY after TLS, config-diff audit
- Request-ID, JSONL audit, IP bans, admin tokens, selftest, upstream IP pin
- Optional upstream mTLS, ACME ARI, systemd MemoryMax / Compose mem/pids

## Deferred / Open backlog

Durable list of follow-ups after **P10–P17**. Active promotion:
[ROADMAP_P17.md](ROADMAP_P17.md) (P16 complete: [ROADMAP_P16.md](ROADMAP_P16.md)).

### Explicitly deferred / declined

| Item | Status | Notes |
|------|--------|-------|
| **E8 HTTP/3 attack corpus** | **done P13.1** | Programmatic QUIC corpus (`tests/h3_attack_corpus.rs`); not a GB archive |
| **E9 Config signing (ed25519)** | **rejected** | Explicitly declined for P10; keep as “no” unless product revisits |

### Crypto / ACME follow-ups

| Item | Notes | Suggested |
|------|-------|-----------|
| **PQC hybrid KEX** (`X25519MLKEM768`) | rustls **aws-lc-rs** seit v0.1.46; LE PQ-Zerts später | **done** [PQC.md](PQC.md) · ADR-011 |
| **DNS-01 Site & Wildcard guides** | Staging→Prod, Cloudflare/file/webhook | **done** [ACME_DNS01.md](ACME_DNS01.md) · [ausführlich](ACME_DNS01_AUSFUEHRLICH.md) |
| **DNS-01 apex+wildcard / cleanup bugs** | Falscher Wildcard-FQDN, TXT-Replace, fremdes Cleanup, Bootstrap-TXT | **done** v0.1.45 |

### Ops / limits / bans

| Item | Notes | Suggested |
|------|-------|-----------|
| Admin `bans` / `unban <ip>` | List + clear temporary bans over admin socket | **done P11.1** |
| Ban-State über Replicas teilen | File-backed HMAC shared ban map (not Redis) | **done P12.6** |
| Sliding ban / Verlängerung bei Strike während Ban | Extend TTL if abuse continues while banned | **done P12.2** |
| Doc formula: `limits.max_connections` ↔ `MemoryMax` / `LimitNOFILE` | Ops guidance aligning TOML + cgroup | **done P11.5** |
| Multiple DNS providers | Cloudflare API + webhook; `file` default | **done P13.2** |

### Audit / logging / metrics

| Item | Notes | Suggested |
|------|-------|-----------|
| Prometheus counter for `audit_dropped` | `sedat_audit_dropped_total` on admin/metrics | **done P11.4** |
| PROXY-Rejects (pre-HTTP) as JSONL event | JSONL `proxy_reject` with reason/stage | **done P11.3** |
| Zeitbasierte Log-Rotation neben Size-Rotate | Age-based rotate for `audit_jsonl` | **done P12.4** |
| Stabilize Pebble ACME CI job | ENTRYPOINT + UA + pin (P15.1); instant-acme 0.8 optional token + unpin (P15.2) | **done P15.2** |
| Prometheus gauge for restart-only drift | Scrapeable `sedat_restart_required{key=…}` from P15.3 snapshot | **done P16.1** |
| `restart_required` on config_reload JSONL | SIEM field on successful reload when boot-bound knobs drift | **done P16.2** |
| Prometheus uptime + bans_active gauges | `sedat_uptime_seconds` / `sedat_bans_active` for dashboards | **done P16.3** |

### Admin / auth / selftest

| Item | Notes | Suggested |
|------|-------|-----------|
| Token auch für Metrics-Sidecar | Auth on loopback `/metrics` when token set | **done P12.1** |
| Token-Rotation ohne Reload | Hot-swap admin token (`reload-token` + overlap) | **done P12.3** |
| Selftest: Upstream-TCP + TLS-ALPN | Deeper connectivity checks | **done P11.6** |
| `selftest --json` | Machine-readable selftest output | **done P11.6** |
| Allowlist parseable check in selftest | Validate `upstream_allowlist` / PROXY CIDRs | **done P11.6** |
| Restart-required drift on status/reload/selftest | Boot snapshot vs live; annotate + fail selftest | **done P15.3** |
| Split health vs ready on restart_required | Liveness always OK; readiness fails on boot drift | **done P17.1** |
| Prometheus proxy_deny counters | Scrapeable HTTP-path denial counters (T4/T6/T13) | **done P17.2** |
| Prometheus proxy_reject counters | Pre-HTTP PROXY reject counters (T1/T12) | **done P17.3** |
| Prometheus rate_limit / ban hit counters | Flood visibility | **done P17.4** |
| Selftest Landlock/seccomp mode detail | Operator clarity for T10 sandbox | **done P17.5** |

### Proxy / upstream / request-id

| Item | Notes | Suggested |
|------|-------|-----------|
| **Security response headers** (CSP / HSTS / Permissions-Policy / Referrer-Policy) | Edge-owned `[security_headers]`, overwrite upstream | **done** v0.2.1 |
| **Fixed response headers per route** | `response_headers` on path route; after global security headers | **done** v0.2.2 |
| **Fail2ban-like ban on attack deny** | `ban_on_attack_strikes` + ban-share | **done** v0.2.5 |
| **Multi-instance naming / systemd@** | `sedat` vs `sedat@%i`, shared bans | **done** v0.2.5 |
| **Per-route limits / long responses (S-01/S-02)** | `max_body_bytes`, `request_timeout_secs`, `response_timeout_secs` on path | **done** v0.2.7 |
| **Client net filter per route (S-06)** | `client_allowlist` / `client_denylist` (IP/CIDR) | **done** v0.2.8 |
| **Kap. 28 stream/IP/H3/tests** | canonical IP, response body/idle, H3 route max, 403/504 tests | **done** v0.2.9 |
| Upstream pools / health / retry (S-03–S-05) | multi-upstream + probe + idempotent retry | **done** v0.2.10 |
| Per-route rate limit | path `rate_limit_per_ip` / `burst` | **done** v0.2.11 |
| Passive upstream health | observe real forwards → member up/down | **done** v0.2.11 |
| Cross-host counters beyond ban-share (S-07) | stay with file bans + Prometheus | won't do in-process |
| Upstream pin: Hostname-Literal + periodisches Re-Resolve | Pin by name + refresh DNS on interval | **done P12.5** |
| Request-ID on all early deny paths | Close remaining gaps (pre-hyper 400/431) | **done P11.2** |
| Hot-reload without process restart | Limits + static TLS (P14.1) + ban-share/ACME live knobs (P14.6); listen/sandbox/metrics/ACME-cold still restart | **done P14.6** |
| HTTP/3 full request proxy | `h3` + `h3-quinn` 0.0.10 → `handle_request`; body buffered | **done P14.2** |
| HTTP/3 streamed bodies | H3 edge streams req/resp; `max_body_bytes` → 413 | **done P14.3** |
| TCP upstream body streaming | Chunked outbound + streamed upstream response | **done P14.4** |
| Upstream TE chunked decode | Decode chunked upstream responses end-to-end | **done P14.5** |

### Won't do (prod)

| Item | Notes |
|------|-------|
| Windows service wrapper | Use WSL/Docker |
| Pingora backend | Rejected for MVP |
| OCSP stapling as hard requirement | LE OCSP sunset |

## Still open (0.3.2)

Authoritative list: [STATUS.md](STATUS.md).

| Item | Notes |
|------|-------|
| Weg B: Client-Zertifikate in sedat prüfen und WebSocket nach Terminierung | Bewusst nicht in P18. P18 reicht den Namen roh durch (`[[passthrough]]`). |
| ACME/TLS release qualification | Trust-profile matrix is a development candidate, not a release gate |
| PQ certificates / ACME (ML-DSA, MTC) | After Let’s Encrypt and clients; KEX hybrid is done |
| Negotiated KEX metric and PQ load test | `docs/PQC.md` Phase C |
| Live Let’s Encrypt (file/TXT zone first; Cloudflare optional) | Not closed as a release gate; see STATUS / DEPLOY_KMBHELP |
| Real Seda binary | Mock-Seda remains the in-repo double |
| SBOM | `cargo cyclonedx` still deferred |

## Spec gaps resolved in Phase 0

- Stack choice: hyper/tokio/rustls (not Pingora)
- Primary platform: Linux; Windows via WSL/Docker
- PROXY trust model documented
