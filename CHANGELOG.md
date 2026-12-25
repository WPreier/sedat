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
# Changelog

All notable changes to SeDat are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.5] – 2026-12-25

### Fixed

- **No IP ban for reused browser connections.** Browsers reuse an open HTTP/2
  or HTTP/3 connection for a second site when the certificate covers both
  names. SeDat answered with **421**, but also counted an attack strike. With
  the default `ban_on_attack_strikes = 1` the address was banned for 60 seconds,
  and the browser's retry on a new connection got **403**. The request is still
  refused with 421, but it no longer counts towards a ban when the SNI is a
  configured `[[routes.hosts]]` name and the Host is a configured route or
  `[[passthrough]]` name. Every other SNI/Host mismatch still bans as before.

### Added

- Deny reason **`misdirected_known_host`** in the JSONL audit log and in
  `sedat_proxy_deny_total` for these requests. `sni_host_mismatch` now only
  covers mismatches with a name that is not configured.
- **`deploy/update-kmbhelp.sh`** installs a prebuilt binary on kmbhelp for all
  running instances, with a check-only mode, backup and rollback
  ([DEPLOY_KMBHELP.md](docs/DEPLOY_KMBHELP.md)).

The configuration schema is unchanged. No configuration change is needed.

## [0.3.4]

- Generate a new bootstrap key per empty state directory. The old private key
  was distributed in earlier releases and must be considered public. The
  old public certificate remains available for detection. Startup rejects
  that leaf certificate, including when configured through explicit paths.
- Repair the locked dependency list for Quinn. The configuration schema is unchanged.

### TLS migration

Before stopping a working instance, compare the SHA-256 fingerprint of the
configured leaf certificate with the retired public certificate.

```sh
openssl x509 -in "$ACTIVE_CERT" -noout -fingerprint -sha256
openssl x509 -in assets/tls/sedat.ppc.at.crt -noout -fingerprint -sha256
```

If they match, provision an independent key and a new certificate before
restarting. Rotate any other certificates that reused the published key.
Keep valid ACME state intact. Back up the configuration and protect key files
from other users. A generated bootstrap certificate does not establish public
trust. Verify the served certificate and upstream health after deployment.

## [0.3.3] – 2026-12-20

### Added

- **`strip_prefix`** on `[[routes.hosts.paths]]` (default `true`). `false`
  forwards the original request path, including the matched prefix, so an
  upstream mounted at `/api/` still sees `/api/...`.
- **`proxy_protocol_outbound`** on the same path route. Empty inherits
  `[proxy_protocol].outbound`. `off`, `v1`, or `v2` override it for that
  route only, so a backend that rejects a binary PROXY header can be
  excluded without turning PROXY off for every host.

## [0.3.2] – 2026-12-18

### Added

- **SNI passthrough** (`[[passthrough]]`, P18): for an exact name, sedat
  forwards the raw TLS connection to a loopback (or pinned) upstream instead
  of terminating it. Client certificates and WebSocket stay end to end.
  Empty table keeps the previous accept path. `schema_version` stays 1.
  Audit events `passthrough_open` / `passthrough_close`, Prometheus counters,
  selftest TCP probe, and `pq: not enforced (passthrough)` when
  `require_pq_kex` is on. Example:
  [examples/passthrough-fleet-telemetry.toml](examples/passthrough-fleet-telemetry.toml).

## [0.3.1] – 2026-12-13

### Added

- **Deploy runbook for kmbhelp** (`docs/DEPLOY_KMBHELP.md`): backup, git pull,
  build, install, TLS/ACME with `file`/TXT zone files, host routes, rollback.
- **ADR-012 SemVer policy** until ACME trust qualification is closed: patch for
  ops/docs, minor for compatible features, major for intentional breaks.

### Changed

- Documented ACME default `enabled = false` and **primary DNS path = `file`**
  (TXT / own zone files). Cloudflare and webhook remain optional second paths
  ([ACME_DNS01.md](docs/ACME_DNS01.md), default config comments).

## [0.3.0] – 2026-12-12

### Added

- **Dedicated Troubleshooting guide (`docs/TROUBLESHOOTING.md`):** Structured,
  human-readable German diagnosis guide covering quick triage commands,
  CLI/config validation, ports/permissions/systemd (`Type=notify`,
  `WatchdogSec`, `StateDirectory`), Landlock/Seccomp-BPF, TLS/SNI/PQ-KEX, ACME
  DNS-01 & ARI, every HTTP proxy error status (`400`–`504`) mapped to JSONL
  audit/Prometheus `reason` labels, PROXY Protocol v1/v2, IP bans/ban-share,
  Admin socket & metrics sidecar, hot-reload vs `restart_required`, HTTP/3, and
  Docker builds.
- **Example config validation test (`tests/examples_validate.rs`):** Ensures
  `assets/default_config.toml` and all shipped example TOML files stay in sync
  with the parser and validator, while `examples/config/bad_line_12.toml` fails
  closed.

### Fixed

- **Selftest accuracy (`src/admin/selftest.rs`):**
  - Removed stale `"tls disabled"` wording and always validate static
    `tls.cert_path` / `tls.key_path` when configured (matching always-on TLS).
  - Updated `upstream_tls_alpn` probe to use `build_upstream_client_config`
    with each route's `upstream_mtls_ca`, `upstream_mtls_cert`, and
    `upstream_mtls_key` so HTTPS upstreams with private CAs or mTLS pass
    `selftest` instead of failing with `UnknownIssuer`.
- **Admin `status` TLS reporting (`src/admin/mod.rs`):** `tls_enabled` now
  reflects the active `TlsState` (`state.tls.is_some() || …`) rather than
  reporting `false` when TLS runs with the default/bundled certificate.
- **Config diff & restart-drift tracking (`src/config/diff.rs`):**
  - Added `limits.ban_on_attack_strikes` to `security_diff` audit logs.
  - Added `experimental.h3` to `RestartOnlySnapshot` and `RESTART_ONLY_KEYS` so
    toggling HTTP/3 on live reload accurately surfaces `restart_required`,
    `ready` -> `ERR not_ready`, `selftest` failure, and
    `sedat_restart_required{key="experimental.h3"} 1`.
- **Scripts (`scripts/compose_pebble_issue.sh`):** Moved `#!/usr/bin/env bash`
  to line 1 so direct execution works on Linux.

### Changed

- **Complete documentation overhaul:** Streamlined and synchronized
  `README.md`, `docs/INSTALL.md`, `docs/UPDATE.md`, `docs/OPERATIONS.md`,
  `docs/CONFIG.md`, `docs/MULTI_INSTANCE.md`, `docs/SECURITY.md`,
  `docs/THREAT_MODEL.md`, `docs/ARCHITECTURE.md`, `docs/DEV_SETUP.md`,
  `docs/PQC.md`, `docs/STATUS.md`, `docs/IDEAS.md`, `docs/ACME_DNS01.md`,
  `assets/docs/sedat.md`, and `examples/config/full.example.toml`. Removed
  leftover host-specific notes,
  historical phase-ID clutter, duplicated IP-ban sections, and the unreferenced
  machine-specific `scripts/cargo-with-msvc.ps1` helper. Added missing `cmake`
  build prerequisite and aligned all docs with v0.3.0 behavior.

## [0.2.20] – 2026-12-12

### Security

- **Boot & OS-Hardening order (`src/main.rs`, `src/hardening/`):** Refactored
  startup from `#[tokio::main]` to a single-threaded pre-runtime phase: bind
  all listeners (HTTP, HTTPS, redirect, metrics, HTTP/3 UDP, Admin Unix socket)
  first, then drop privileges and install Landlock + Seccomp-BPF while still
  single-threaded so every Tokio worker thread inherits the sandbox.
- **Landlock & Seccomp completeness (`src/hardening/`, `deploy/seccomp/sedat.json`):**
  Added missing read/write paths (config parent, TLS cert/key, ACME CA/token,
  mTLS CA/client cert, audit JSONL parent, ban-share file/parent, DNS-01 file
  dir, `/etc/resolv.conf`, `/etc/hosts`, `/etc/ssl/certs`), fixed
  `landlock_create_ruleset` ABI probing (`v1`–`v5`), removed `unsafe`
  single-thread assumptions, and added missing runtime syscalls (`flock`,
  `fchmod`, `ftruncate`, `statx`, `newfstatat`, `getrandom`, `rseq`, etc.) to
  both the BPF allowlist and Docker seccomp profile.
- **systemd units (`deploy/sedat.service`, `deploy/sedat@.service`):** Switched
  `Type=notify`, added `AmbientCapabilities=CAP_NET_BIND_SERVICE` and
  `CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_CHOWN`,
  tightened `ReadWritePaths=`, and ensured `sedat` drops to its unprivileged
  user cleanly.
- **Fail-closed Unix Admin Socket & Metrics Sidecar (`src/admin/mod.rs`):**
  Admin socket creation fails closed if `chown`/`chmod` fails; lines are capped
  at 4 KiB with a 30 s idle timeout and a 5-failure `AUTH` lockout; blocking
  admin operations (`reload`, `reload-token`, `selftest`, `SIGHUP`) run via
  `spawn_blocking`; loopback metrics sidecar validates the `Host` header against
  DNS rebinding, enforces `header_read_timeout`, and escapes `\n`/`\r` in
  Prometheus labels.
- **Atomic `0o600` secret writes (`src/config/mod.rs`, `src/acme/mod.rs`,
  `src/limits/ban_share.rs`):** Replaced non-atomic write+chmod sequences with
  unique temp files created directly with mode `0o600`, `sync_all`, and atomic
  rename. Added cross-process `flock` serialization and expired-entry pruning to
  ban-share writes.
- **OPSEC cleanup:** Replaced internal hostnames, RFC1918 lab IPs, and
  placeholder tokens in `assets/default_config.toml`, `docs/`, `examples/`,
  `docker-compose.dev.yml`, `deploy/Dockerfile.dev`, and `scripts/` with RFC
  5737 / RFC 2606 documentation addresses (`example.com`, `192.0.2.x`,
  `198.51.100.x`, `203.0.113.x`). The bundled temporary bootstrap certificate
  (`assets/tls/sedat.ppc.at.{crt,key}`) and manufacturer attribution remain
  unchanged as requested.

### Fixed

- **Proxy & Protocol (`src/proxy/`, `src/tls/mod.rs`, `src/http3.rs`):**
  - Enforced `max_header_bytes` and `max_headers` consistently on HTTP/1,
    HTTP/2, and HTTP/3; fixed `raw_http_headers_smuggling` to reject conflicting
    duplicate `Content-Length` headers and obfuscated `Content-Length :`
    spacing; closed `path_has_traversal` gaps for `%2e%2e`, `%2f`, `%5c`, `%00`.
  - Fixed `forward.rs` hop-by-hop header stripping (including `Connection`
    nominated headers), response body streaming limits (`Limited` + idle/total
    timeouts), upstream `Host` header handling, and PROXY Protocol v2 header
    injection on pooled/retried connections.
  - Fixed TLS SNI vs `Host` mismatch checks, H2 `header_read_timeout` /
    `max_concurrent_streams` / `max_header_list_size`, and HTTP/3 UDP accept
    semaphore release + per-stream timeouts and header caps.
  - Fixed `proxy_protocol.rs` v2 length validation and `PrefixedStream`
    buffering edge cases; fixed `router.rs` longest-prefix boundary matching;
    fixed `pool.rs` health check path validation and upstream mTLS client
    builder (`upstream_mtls.rs`).
- **Limits & Config (`src/limits/mod.rs`, `src/config/validate.rs`):**
  - Eliminated deadlock/lock-holding across ban-share disk I/O by dropping
    `DashMap` shard and per-IP locks before publishing; throttled sliding-ban
    disk writes; bounded `ips` and `route_ips` maps to 100 000 entries with
    stale eviction.
  - Fixed IPv4-mapped IPv6 CIDR underflow panic in `ip_in_cidr`; allowed
    wildcard ACME domains (`*.example.com`); fixed `metrics_listen` validation
    and rejected control characters in `upstream_health_path`.
  - Fixed `--resetconfig` (now exits cleanly without starting listeners) and
    made `--validate` strictly read-only.
- **ACME (`src/acme/`):**
  - Reused persisted `acme_account.json` across restarts when directory host
    matches; added `Notify` wake-up on config reload; honored ARI `Retry-After`;
    skipped already-`Valid` authorizations; ensured DNS-01 cleanup runs on both
    success and failure (including Webhook token tracking); added 30 s timeouts
    and 1 MiB body caps on DNS/ARI HTTP requests; fixed UTF-8 safe log
    truncation.
- **Audit & Selftest (`src/audit.rs`, `src/admin/selftest.rs`):** Fixed JSONL
  rotation race/size accounting; tightened `state_dir.is_dir()` checks,
  `client_allowlist`/`client_denylist` validation, pool member checks, and
  runtime sandbox reporting.
- **Cargo & Tests (`Cargo.toml`, `tests/`, `.github/workflows/ci.yml`):**
  Switched `quinn` to `rustls-aws-lc-rs` (removing duplicate `ring`), enabled
  `overflow-checks = true` in release profile, fixed HTTP/2 `END_STREAM` flag
  bug and no-op assertions in `h2_attack_corpus`, `attack_hygiene`, and
  `h3_attack_corpus`, and added `release/**` + `--features http3 --lib` to CI.

## [0.2.19] – 2026-12-10

### Changed

- The TLS listener always starts. When `tls.cert_path` and `tls.key_path` are
  omitted and `state_dir` has no leaf yet, SeDat installs the bundled
  self-signed certificate for `sedat.ppc.at` (`assets/tls/`). An existing
  leaf is kept. ACME, when enabled, renews that leaf.
- Default config enables TLS and ACME (staging) and routes `example.com` and
  `www.example.com` to `127.0.0.1:8002`, `site2.example.com` and
  `www.site2.example.com` to `127.0.0.1:8001`.

### Fixed

- Missing or unreadable configuration, TLS, ACME CA, upstream mTLS, and DNS
  challenge files now name the path and the reason. A missing certificate is
  reported as "TLS certificate file does not exist", not only the operating
  system text. Bind failures name the address. A certificate without its key,
  or a key without its certificate, refuses to start instead of being replaced.

## [0.2.18] – 2026-12-10

### Fixed

- Before the privilege drop, chown `server.state_dir` to `server.user` and
  `server.group`. systemd `StateDirectory=` with `User=root` resets that
  directory to root on every start. Only the directory inode is changed;
  files already inside it, including a root-owned ban-share secret, stay as
  they are. Startup fails closed if the chown fails.

## [0.2.17] – 2026-12-10

### Changed

- Documented the current product boundary in `docs/STATUS.md`: what is
  implemented, what is still unqualified (ACME trust profile, PQ
  authentication, live Let’s Encrypt staging, Seda binary, SBOM), and what
  stays out of scope on purpose.
- Corrected stale notes: README status, ban residual in the threat model,
  P09 extra-idea disposition, Phase-8 ARI triage, and the pre-fix ACME
  wildcard write-up (fixed since v0.1.45).

## [0.2.16] – 2026-12-09

### Security

- Removed unmaintained crates from the direct dependency tree:
  - `chrono` → **`jiff`** (audit timestamps, ACME ARI RFC 3339 parse;
    RUSTSEC-2026-0543).
  - `rustls-pemfile` → **`rustls-pki-types` `PemObject`** (TLS / mTLS / ARI
    PEM load; RUSTSEC-2025-0134).
- Bumped direct `webpki-roots` **0.26 → 1.0** (current CCADB roots; drops the
  0.26 compatibility shim).
- Documented dependency hygiene in `docs/SECURITY.md`.

## [0.2.15] – 2026-12-09

### Security

- Dependency updates (Cargo.lock only) for advisories reported by `cargo deny`:
  `serde_json` 1.0.154 → 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650,
  RUSTSEC-2026-0659), `url` 2.5.8 → 2.5.9 (RUSTSEC-2026-0592); yanked
  `pin-project-lite` 0.2.18 → 0.2.19 and `serde_core`/`serde_derive` → 1.0.230.
- Open at release time (closed in **0.2.16**): `chrono` unmaintained
  (RUSTSEC-2026-0543), `rustls-pemfile` unmaintained (RUSTSEC-2025-0134).

### Fixed

- CI was red on `main` (step "Format", at least since 2026-12-08): `cargo fmt --all` applied
  (formatting only). Seven new clippy lints of current stable Rust fixed
  without behaviour change (`needless_return` allowed in cfg-gated
  `sd_notify`, `502..=504` range, needless borrow, `unwrap_or`,
  `result_unit_err` allowed on `ordered_attempts`).

Change by Claude (Anthropic), requested by Wolfgang Preier, 2026-12-09.

## [0.2.14] – 2026-12-08

### Added

- **Manufacturer / authors:** Ing. Wolfgang Preier (Penguin Power Communication —
  Sportplatzgasse 3, 7441 Pilgersdorf, +43 664 8585826, preier@ppc.at,
  https://ppc.at) and co-author Cursor (Auto / Composer) in `AUTHORS.md`,
  `NOTICE`, `docs/IMPRESSUM.md`, README, Cargo `authors`/`homepage`, and
  install/license docs.

## [0.2.13] – 2026-12-08

### Changed

- **Brand title:** overarching product title is now
  **SeDat — Sovereign European Application Platform** (README, docs, NOTICE,
  Cargo description, CLI `about`, systemd unit descriptions, embedded docs).

## [0.2.12] – 2026-12-08

### Changed

- **License:** project is exclusively **Apache License 2.0** (SPDX `Apache-2.0`).
  Added root `LICENSE` + `NOTICE`, `docs/LICENSE.md`, SPDX/copyright headers on
  Rust sources and documentation. Cargo `license` field updated from
  `MIT OR Apache-2.0` to `Apache-2.0`.

## [0.2.11] – 2026-12-08

### Added

- **Per-route rate limit:** optional `rate_limit_per_ip` / `rate_limit_burst` on
  a path (in addition to global `[limits]`). Bucket keyed by host+prefix+IP;
  overflow → **429** (`route_rate_limit`). Does not create separate bans.
- **Passive upstream health:** real forward outcomes (connect/IO/timeout/TLS and
  abandoned 502/503/504) update pool member health when
  `upstream_health_passive` is true (default). Thresholds:
  `upstream_health_fail_threshold` (default 3) /
  `upstream_health_recover_threshold` (default 1). Works with or without active
  probes; all members down still → **503**.

## [0.2.10] – 2026-12-08

### Added

- **Upstream pools (S-03):** optional `upstreams = ["http://…", …]` with
  `upstream_policy` = `first` | `rr` | `random`. Shared `upstream_allowlist`
  applies to all members; `upstream` remains for single-backend configs.
- **Health probes (S-04):** `upstream_health_interval_secs` + method
  (`tcp`/`head`/`get`); unhealthy members skipped; all down → **503**.
  Metric `sedat_upstream_up{upstream=…}`; admin command `upstreams`.
- **Idempotent retry (S-05):** `retry_max`, `retry_backoff_ms`,
  `retry_methods` (default GET/HEAD). Retries on connect/IO/timeout/TLS and
  upstream 502/503/504 before any response body is sent; next pool member.

## [0.2.9] – 2026-12-08

### Fixed

- **IPv4-mapped peers (`::ffff:…`):** canonicalize with `IpAddr::to_canonical`
  before ban / rate / client-net checks so IPv4 CIDR entries work on `[::]`
  listeners (Kap. 28 #1).
- **Long streams:** optional `max_response_body_bytes = 0` (unlimited) and
  `response_idle_timeout_secs` so SSE/event streams are not cut by request
  `max_body_bytes` and hung pumps idle out (Kap. 28 #2–#3).
- **HTTP/3:** resolve route before body pump and apply route `max_body_bytes`
  when Host/path are known (Kap. 28 #4).

### Added

- Integration tests: proxy **403** (`client_denylist`) and **504** (upstream
  hang / route timeout) (Kap. 28 #5).

## [0.2.8] – 2026-12-08

### Added

- **Per-route client net filter (S-06):** `client_allowlist` / `client_denylist`
  (IP/CIDR only) on each path. Denylist first, then allowlist; mismatch →
  **403** (`client_net_deny`, not an attack ban).

## [0.2.7] – 2026-12-08

### Added

- **Per-route limits (S-01 / S-02):** optional `max_body_bytes`,
  `request_timeout_secs`, and `response_timeout_secs` on each path route.
  Omitted → global `[limits]`. Response timeout covers upstream headers + body
  pump (504 on overall/request-phase timeout).

## [0.2.6] – 2026-12-08

### Fixed

- **Landlock + ban-share:** allow `ban_share_secret_file` (RO) and the
  `ban_share_path` parent (RW) outside `state_dir`, so `sedat@…` instances can
  share `/var/lib/sedat/shared_bans.json` with the main process.

## [0.2.5] – 2026-12-07

### Added

- **Fail2ban-like attack bans:** `limits.ban_on_attack_strikes` (default **1**)
  bans the client IP after consecutive attack-class denials (smuggling, header
  bomb, path traversal, Host/SNI tricks). TTL = `ban_duration_secs`; optional
  sliding extend; sync via existing ban-share. Manual `unban` still available.
- **Multi-instance ops:** [docs/MULTI_INSTANCE.md](docs/MULTI_INSTANCE.md) naming
  (`sedat` vs `sedat@%i`), paths, Prometheus; template
  [deploy/sedat@.service](deploy/sedat@.service).

## [0.2.4] – 2026-12-06

### Fixed

- **Seccomp:** allow `chmod`/`fchmod`/`chown` so admin socket ACL (0600/0660)
  can apply after drop (removes harmless WARN).

## [0.2.3] – 2026-12-06

### Fixed

- **systemd `Type=notify`:** actually send `READY=1` / `WATCHDOG=1` on
  `$NOTIFY_SOCKET` (previously only logged). Stops hung `systemctl start/restart`.
- **Landlock + admin socket:** allow `admin_socket` parent (e.g. `/run/sedat`)
  as RW and chown it before privilege drop; allow `/run` read for notify.

## [0.2.2] – 2026-12-06

### Added

- **Per-route `response_headers`:** fixed name/value pairs on each path route,
  applied after global `[security_headers]` (same name overwrites). Hop-by-hop
  names rejected at validation. Docs: CONFIG / SECURITY.

  *Hinweis / review tip:* Anregung zu „festen Antwort-Headern je Route“ aus
  einer **Claude**-Code-Review (Anthropic); Umsetzung in SeDat.

## [0.2.1] – 2026-12-05

### Added

- **`[security_headers]`:** SeDat injects `Content-Security-Policy`,
  `Strict-Transport-Security` (TLS only), `Permissions-Policy`, and
  `Referrer-Policy` on client responses (overwrite upstream; configurable;
  default on). Docs: CONFIG / SECURITY.

  *Hinweis / review tip:* Fehlende Browser-Sicherheitsheader (CSP, HSTS,
  Permissions-Policy, Referrer-Policy) wurden von **Claude** (Anthropic) in
  einer Review angemerkt; SeDat stellt die Werte am Edge bereit.

## [0.2.0] – 2026-12-05

### Fixed

- **Proxy HTTP/2:** resolve hostname from `:authority` when `Host` is absent
  (Chrome no longer gets `400 Missing Host`).
- **ACME bootstrap:** keep existing leaf across restarts; detect LE staging
  via X.509 issuer (not PEM ASCII); self-signed boot no longer blocks the
  first Let’s Encrypt order.
- **Lab / Docker:** host ports 8080/8443; build on `rust:bookworm` for glibc;
  Seda listen on lab network IP `172.28.0.10`.

### Added

- **`acme.dns_propagation_wait_secs`:** after presenting all DNS-01 TXT values,
  wait before `set_ready` (manual/`file` provider). Longer order poll when set.

### Changed

- **Docs / lab:** manual DNS (`file`) first; Cloudflare optional. Lab
  [examples/lab_ppc_at/](examples/lab_ppc_at/) uses file + 180s wait; guide
  covers no-public-IP testing via hosts file.
- **SemVer:** minor bump for the ppc.at lab, PQC aws-lc-rs path, and ACME
  DNS-01 operator guides shipped since 0.1.x.

## [0.1.46] – 2026-12-05

### Changed

- **PQC hybrid KEX:** switch rustls / hyper-rustls / instant-acme / rcgen from
  `ring` to **`aws-lc-rs`** so TLS 1.3 offers `X25519MLKEM768` by default
  (classical leaf certs unchanged). ADR-011; selftest `tls_pq_kx`; cmake in
  Dockerfile + CI. Docs: [PQC.md](docs/PQC.md), ARCHITECTURE, SECURITY.

### Added

- **Lab** [examples/lab_ppc_at/](examples/lab_ppc_at/): Docker Compose SeDat+Seda
  Hello-Site for `sedat-lab.ppc.at` (DNS-01 Staging, PROXY v2, admin/user scripts).

## [0.1.45] – 2026-12-05

### Fixed

- **ACME DNS-01 apex+wildcard:** strip `*.` for challenge FQDN; Cloudflare keeps
  multiple TXT values and deletes only owned record IDs; cleanup also after
  failed Cloudflare orders. File provider appends multi-TXT lines.
- **ACME bootstrap:** self-signed install no longer calls DNS `present`
  (removed orphan `self-signed-dev` TXT risk).

### Added

- Detailed guides [docs/ACME_DNS01_AUSFUEHRLICH.md](docs/ACME_DNS01_AUSFUEHRLICH.md)
  and [docs/PQC_AUSFUEHRLICH.md](docs/PQC_AUSFUEHRLICH.md); README / INSTALL /
  OPERATIONS / PQC cross-links.

## [0.1.44] – 2026-12-05

### Added

- **PQC readiness:** [docs/PQC.md](docs/PQC.md) — LE/industry hybrid KEX
  (`X25519MLKEM768`) now vs. PQ certificates later; SeDat `ring` → `aws-lc-rs`
  migration checklist.
- **ACME DNS-01 guide:** [docs/ACME_DNS01.md](docs/ACME_DNS01.md) — single site
  and apex+wildcard (Cloudflare / file / webhook), staging→production.
  Cross-links in README, SECURITY, INSTALL, CONFIG, OPERATIONS, IDEAS,
  `full.example.toml`.

## [0.1.43] – 2026-11-22

### Added

- **Docs guides:** detailed [INSTALL.md](docs/INSTALL.md) and
  [UPDATE.md](docs/UPDATE.md); annotated
  [examples/config/full.example.toml](examples/config/full.example.toml);
  README / CONFIG / OPERATIONS / DEV_SETUP cross-links. Phase note
  [docs/phases/P17_06_docs_guides.md](docs/phases/P17_06_docs_guides.md).

## [0.1.42] – 2026-11-22

### Added

- **P17.5 Selftest sandbox modes:** selftest checks `hardening_landlock` /
  `hardening_seccomp` (PASS with mode detail; FAIL on invalid enum). Phase note
  [docs/phases/P17_05_selftest_sandbox_modes.md](docs/phases/P17_05_selftest_sandbox_modes.md).

## [0.1.41] – 2026-11-22

### Added

- **P17.4 Prometheus rate/ban counters:** expose `sedat_rate_limited_total` and
  `sedat_ban_hits_total` for T13 flood visibility. Phase note
  [docs/phases/P17_04_rate_ban_counters.md](docs/phases/P17_04_rate_ban_counters.md).

## [0.1.40] – 2026-11-22

### Added

- **P17.3 Prometheus proxy_reject counters:** expose fixed-cardinality
  `sedat_proxy_reject_total{reason,stage}` for pre-HTTP inbound PROXY rejects.
  Phase note
  [docs/phases/P17_03_proxy_reject_counters.md](docs/phases/P17_03_proxy_reject_counters.md).

## [0.1.39] – 2026-11-22

### Added

- **P17.2 Prometheus proxy_deny counters:** expose fixed-cardinality
  `sedat_proxy_deny_total{reason="…"}` (counts even when JSONL audit is off).
  Phase note
  [docs/phases/P17_02_proxy_deny_counters.md](docs/phases/P17_02_proxy_deny_counters.md).

## [0.1.38] – 2026-11-22

### Changed

- **P17.1 health vs ready:** `health` stays liveness (`OK healthy`, optional
  `restart_required` note). `ready` is readiness and returns
  `ERR not_ready restart_required=…` when boot-bound knobs drifted. Roadmap
  [docs/ROADMAP_P17.md](docs/ROADMAP_P17.md); phase note
  [docs/phases/P17_01_ready_restart_required.md](docs/phases/P17_01_ready_restart_required.md).

## [0.1.37] – 2026-11-22

### Added

- **P16.3 Prometheus uptime + bans:** expose `sedat_uptime_seconds` and
  `sedat_bans_active` gauges on admin/metrics. Phase note
  [docs/phases/P16_03_uptime_bans_gauges.md](docs/phases/P16_03_uptime_bans_gauges.md).

## [0.1.36] – 2026-11-22

### Added

- **P16.2 config_reload restart_required:** JSONL `config_reload` events include
  `restart_required: […]` (boot-bound keys still needing process restart). Phase note
  [docs/phases/P16_02_reload_restart_required_audit.md](docs/phases/P16_02_reload_restart_required_audit.md).

## [0.1.35] – 2026-11-22

### Added

- **P16.1 Prometheus restart_required gauges:** expose
  `sedat_restart_required{key="…"}` (0/1) for all boot-bound keys from the P15.3
  snapshot so scrapers/alerts need not parse admin text. Phase note
  [docs/phases/P16_01_restart_required_gauge.md](docs/phases/P16_01_restart_required_gauge.md).

## [0.1.34] – 2026-11-22

### Added

- **P15.3 Restart-required drift:** boot snapshot of listen/sandbox/metrics/ACME-cold
  knobs; admin `status`/`reload` annotate `restart_required=…` and selftest fails
  when live config drifts. Next: [docs/ROADMAP_P16.md](docs/ROADMAP_P16.md). Phase note
  [docs/phases/P15_03_restart_required_drift.md](docs/phases/P15_03_restart_required_drift.md).

## [0.1.33] – 2026-11-22

### Changed

- **P15.2 instant-acme 0.8:** upgrade so `Challenge.token` is optional (newer
  Pebble `dns-persist-01` omits it). Unpin Compose Pebble to `:latest`. Phase note
  [docs/phases/P15_02_instant_acme_token.md](docs/phases/P15_02_instant_acme_token.md).

## [0.1.32] – 2026-11-21

### Fixed

- **P15.1 Pebble CI hard-green:** ACME HTTP client sends `User-Agent`; Compose
  pins `ghcr.io/letsencrypt/pebble:2.7.0` (avoids `:latest` `dns-persist-01`
  breaking `instant-acme` 0.7 `token` deser). Pebble job is a hard gate again.
  Phase note
  [docs/phases/P15_01_pebble_ci_stabilize.md](docs/phases/P15_01_pebble_ci_stabilize.md).

## [0.1.31] – 2026-11-21

### Fixed

- **P15.1 Stabilize Pebble CI:** Compose Pebble `command` matches image ENTRYPOINT
  `/app` (flags only; drop bogus `-dnsserver`); CI wait fails fast with container
  logs. Roadmap [docs/ROADMAP_P15.md](docs/ROADMAP_P15.md); phase note
  [docs/phases/P15_01_pebble_ci_stabilize.md](docs/phases/P15_01_pebble_ci_stabilize.md).

## [0.1.30] – 2026-11-21

### Changed

- **P14.6 Hot-reload remaining knobs:** admin/`SIGHUP` reload hot-swaps ban-share
  store (invalid config keeps previous — fail-closed) and live ACME knobs when
  the renewal loop was started at boot (`enabled=false` idles). Still restart-only:
  listen binds, Landlock/seccomp, metrics bind, ACME enable from cold. Phase note
  [docs/phases/P14_06_hot_reload_remaining.md](docs/phases/P14_06_hot_reload_remaining.md).

## [0.1.29] – 2026-11-21

### Added

- **P14.5 Upstream chunked decode:** decode upstream `Transfer-Encoding: chunked`
  responses into a plain streamed body (TE takes precedence over Content-Length;
  trailers discarded). Oversize vs `max_body_bytes` fail-closed. Phase note
  [docs/phases/P14_05_upstream_chunked_decode.md](docs/phases/P14_05_upstream_chunked_decode.md).

## [0.1.28] – 2026-11-21

### Changed

- **P14.4 TCP upstream body streaming:** outbound HTTP/1.1 uses chunked
  transfer (no full request buffer); upstream responses stream via channel
  under `max_body_bytes`. Oversize is fail-closed (**413**). Phase note
  [docs/phases/P14_04_tcp_upstream_stream.md](docs/phases/P14_04_tcp_upstream_stream.md).

## [0.1.27] – 2026-11-21

### Changed

- **P14.3 H3 streamed bodies:** H3 edge streams request DATA into a channel body
  and response frames out (no full intermediate buffer); oversize vs
  `max_body_bytes` is fail-closed with **413**. Proxy success path no longer
  re-collects response bodies. Phase note
  [docs/phases/P14_03_h3_streamed_bodies.md](docs/phases/P14_03_h3_streamed_bodies.md).

## [0.1.26] – 2026-11-21

### Added

- **P14.2 HTTP/3 request proxy:** feature `http3` now includes hyperium `h3`
  0.0.8 + `h3-quinn` 0.0.10; QUIC streams resolve requests and run through
  `proxy::handle_request` (bodies buffered under `max_body_bytes`). Smoke test
  `tests/h3_proxy.rs`; CI clippy/tests with `--features http3`. Phase note
  [docs/phases/P14_02_h3_request_proxy.md](docs/phases/P14_02_h3_request_proxy.md).

## [0.1.25] – 2026-11-21

### Added

- **P14.1 Broaden hot-reload:** `Limiter::reconfigure` on admin/`SIGHUP` reload;
  static TLS cert/key hot-swap when paths are set; Unix SIGHUP handler.
  Restart still required for listen/sandbox/ACME/ban-share. Roadmap
  [docs/ROADMAP_P14.md](docs/ROADMAP_P14.md); phase note
  [docs/phases/P14_01_hot_reload_broaden.md](docs/phases/P14_01_hot_reload_broaden.md).

## [0.1.24] – 2026-11-21

### Added

- **P13.2 Multiple DNS providers:** working Cloudflare DNS-01 (API v4, zone
  lookup, TXT present/cleanup) and generic HTTP **webhook** provider; injectable
  `DnsHttpTransport` for mocks. Secrets via `SEDAT_CLOUDFLARE_API_TOKEN` /
  `SEDAT_DNS_WEBHOOK_BEARER`. Default remains `dns_provider = "file"` + ACME
  `directory = "staging"`. Phase note
  [docs/phases/P13_02_dns_providers.md](docs/phases/P13_02_dns_providers.md).

## [0.1.23] – 2026-11-21

### Added

- **P13.1 / E8 HTTP/3 attack corpus:** programmatic QUIC connection flood, UDP
  junk, and stream-open storm tests (`tests/h3_attack_corpus.rs`) behind
  `--features http3`, with strict caps (no multi-GB archive). Roadmap
  [docs/ROADMAP_P13.md](docs/ROADMAP_P13.md); phase note
  [docs/phases/P13_01_e8_h3_corpus.md](docs/phases/P13_01_e8_h3_corpus.md).

### Fixed

- **`http3` feature build:** drop broken optional `h3` / `h3-quinn` 0.0.7
  (quinn 0.11 `StreamId` API drift); feature is Quinn-only for the experimental
  listener + corpus. Set QUIC ALPN to `h3`.
- **CI vs rustc 1.100:** `cargo fmt` sweep + clippy cleanups
  (`manual_contains`, `io_other_error`, `&Box<T>`, etc.); allow
  `clippy::field_reassign_with_default` for test helpers.

## [0.1.22] – 2026-11-21

### Added

- **P12.6 Shared ban state:** optional file-backed HMAC JSON map
  (`limits.ban_share_path` + `SEDAT_BAN_SHARE_SECRET` / secret file); max expiry
  wins; unban tombstones; disabled by default; fail-closed without secret.
  **P12 complete.** Phase note
  [docs/phases/P12_06_shared_ban_state.md](docs/phases/P12_06_shared_ban_state.md).

## [0.1.21] – 2026-11-21

### Added

- **P12.5 Upstream pin re-resolve:** `upstream_allowlist` accepts hostname
  literals beside IP/CIDR; cached DNS refresh via `upstream_dns_refresh_secs`
  (default 60, `0` = every connect); fail-closed if the expanded pin is empty or
  peers leave it. Phase note
  [docs/phases/P12_05_upstream_pin_reresolve.md](docs/phases/P12_05_upstream_pin_reresolve.md).

## [0.1.20] – 2026-11-21

### Added

- **P12.4 Time-based audit rotation:** `logging.audit_jsonl_max_age_secs`
  (default `0` = off) rotates `audit_jsonl` to `*.jsonl.1` beside the existing
  size trigger. Phase note
  [docs/phases/P12_04_audit_age_rotate.md](docs/phases/P12_04_audit_age_rotate.md).

## [0.1.19] – 2026-11-21

### Added

- **P12.3 Token rotation without full reload:** admin `reload-token` re-reads
  `SEDAT_ADMIN_TOKEN` / `admin_token_file` / `admin_token` into a live gate
  shared by socket `AUTH` and metrics Bearer; dual-token overlap via
  `admin_token_overlap_secs` (default 300); fail-closed if sources would clear
  auth. JSONL `admin_token_reload`. Phase note
  [docs/phases/P12_03_token_rotation.md](docs/phases/P12_03_token_rotation.md).

## [0.1.18] – 2026-11-21

### Added

- **P12.2 Sliding / extending bans:** while banned, continued hits refresh TTL
  to `now + ban_duration_secs` (`ban_extend_while_banned = true` by default);
  JSONL `ip_ban_extend` (throttled by `ban_extend_min_interval_secs`, default 1).
  Phase note [docs/phases/P12_02_sliding_bans.md](docs/phases/P12_02_sliding_bans.md).

## [0.1.17] – 2026-11-21

### Added

- **P12.1 Metrics sidecar token:** when an admin token is set, loopback
  `GET /metrics` requires `Authorization: Bearer <token>` (fail-closed);
  JSONL `metrics_auth_fail` on reject. Admin socket AUTH unchanged. Phase note
  [docs/phases/P12_01_metrics_sidecar_token.md](docs/phases/P12_01_metrics_sidecar_token.md).
- Roadmap [docs/ROADMAP_P12.md](docs/ROADMAP_P12.md).

## [0.1.16] – 2026-11-21

### Added

- **P11.6 deepen admin selftest:** allowlist CIDR parse checks; short-timeout
  upstream TCP + TLS/ALPN probes (capped); `selftest json` / `--json` machine
  output. Phase note
  [docs/phases/P11_06_selftest_deepen.md](docs/phases/P11_06_selftest_deepen.md).
- **P11 complete** — see [docs/ROADMAP_P11.md](docs/ROADMAP_P11.md).

## [0.1.15] – 2026-11-21

### Added

- **P11.5 limits ↔ cgroup sizing docs:** practical formulas linking
  `limits.max_connections` to `MemoryMax` / `LimitNOFILE` / `TasksMax` in
  OPERATIONS + CONFIG; unit comments and a defaults coherence test. Phase note
  [docs/phases/P11_05_limits_cgroup_sizing.md](docs/phases/P11_05_limits_cgroup_sizing.md).

## [0.1.14] – 2026-11-21

### Added

- **P11.4 Prometheus `audit_dropped`:** counter `sedat_audit_dropped_total`
  on admin `metrics` and the loopback `/metrics` sidecar (JSONL drops under
  lock contention or I/O error). Phase note
  [docs/phases/P11_04_audit_dropped_metrics.md](docs/phases/P11_04_audit_dropped_metrics.md).

## [0.1.13] – 2026-11-20

### Added

- **P11.3 PROXY-reject JSONL:** inbound PROXY policy failures emit
  `proxy_reject` (`reason`, `stage=plaintext|after_tls`, `request_id=null`)
  before the connection is dropped. Phase note
  [docs/phases/P11_03_proxy_reject_jsonl.md](docs/phases/P11_03_proxy_reject_jsonl.md).

## [0.1.12] – 2026-11-20

### Added

- **P11.2 Request-ID on early denials:** pre-hyper smuggling (400) and
  incomplete/oversized header blocks (431) now echo `x-request-id` (when
  enabled) and emit JSONL `proxy_deny` with the same id; handler denials
  already covered via `deny_response`. Phase note
  [docs/phases/P11_02_request_id_early_deny.md](docs/phases/P11_02_request_id_early_deny.md).

## [0.1.11] – 2026-11-20

### Added

- **P11.1 Admin bans / unban:** admin socket commands `bans` (list active
  temporary bans with remaining TTL) and `unban <ip>` (clear one ban);
  token-auth aware; JSONL `admin_unban` on success. Phase note
  [docs/phases/P11_01_admin_bans.md](docs/phases/P11_01_admin_bans.md).
- Open backlog written to [docs/IDEAS.md](docs/IDEAS.md); roadmap
  [docs/ROADMAP_P11.md](docs/ROADMAP_P11.md).

## [0.1.10] – 2026-11-20

### Added

- **P10.10 systemd / cgroup limits:** `deploy/sedat.service` sets `MemoryHigh`,
  `MemoryMax`, `TasksMax`, `LimitNOFILE`, `CPUQuota` plus extra Protect*
  knobs; Compose proxy profile mirrors memory/pids. Phase note
  [docs/phases/P10_10_systemd_memory.md](docs/phases/P10_10_systemd_memory.md).
- **P10 complete** (E8 deferred, E9 skipped) — see [docs/ROADMAP_P10.md](docs/ROADMAP_P10.md).

## [0.1.9] – 2026-11-20

### Added

- **P10.9 / E7 Seccomp-BPF:** built-in syscall allowlist (`sedat-default-v1`) via
  `seccompiler`, installed with TSYNC after drop. `hardening.seccomp=auto` falls
  back to NO_NEW_PRIVS if BPF fails; `required` is fail-closed. Docker profile
  mirror: `deploy/seccomp/sedat.json`.
- Phase note [docs/phases/P10_09_seccomp_bpf.md](docs/phases/P10_09_seccomp_bpf.md).

## [0.1.8] – 2026-11-20

### Added

- **P10.8 / E2 ACME ARI:** prefer RFC 9773 `renewalInfo` suggested windows when
  the CA directory exposes them (`acme.ari = true` by default); otherwise renew
  at `notAfter − acme.renew_days_before` (default 30). Renewal loop no longer
  re-issues every 24h blindly.
- Phase note [docs/phases/P10_08_acme_ari.md](docs/phases/P10_08_acme_ari.md).

## [0.1.7] – 2026-11-20

### Added

- **P10.7 / E1 optional upstream mTLS:** `https://` upstreams with optional
  `upstream_mtls_cert` / `upstream_mtls_key` / `upstream_mtls_ca` (all default
  empty / off). Plaintext `http://` remains the recommended default for Seda.
  Outbound PROXY is skipped on HTTPS (TLS ClientHello first).
- Phase note [docs/phases/P10_07_upstream_mtls.md](docs/phases/P10_07_upstream_mtls.md).

## [0.1.6] – 2026-11-20

### Added

- **P10.6 / E3 Upstream IP pin:** optional per-route `upstream_allowlist`
  (IPs/CIDRs). When set, DNS results and connected peer must match
  (fail-closed 502 / audit `upstream_ip_pin`).
- Phase note [docs/phases/P10_06_upstream_ip_pin.md](docs/phases/P10_06_upstream_ip_pin.md).

## [0.1.5] – 2026-11-20

### Added

- **P10.5 / E6 Admin selftest:** `selftest` admin command runs structured
  health checks (config, listens, PROXY encode, limits, TLS paths, uptime);
  optional JSONL `admin_selftest` event.
- Phase note [docs/phases/P10_05_admin_selftest.md](docs/phases/P10_05_admin_selftest.md).

## [0.1.4] – 2026-11-20

### Added

- **P10.4 / E4 Admin tokens:** optional `AUTH <token>` on the admin Unix socket
  (`SEDAT_ADMIN_TOKEN` > `admin_token_file` > `admin_token`). Empty = FS ACL
  only. Constant-time verify; failed auth → JSONL `admin_auth_fail`.
- Phase note [docs/phases/P10_04_admin_tokens.md](docs/phases/P10_04_admin_tokens.md).

## [0.1.3] – 2026-11-20

### Added

- **P10.3 Temporary IP bans:** after consecutive rate-limit denials
  (`limits.ban_after_rate_limit_strikes`, default 20; `0` disables), ban the
  client IP for `ban_duration_secs` (default 60) with **403** fail-closed
  responses; log ban/unban via tracing and JSONL (`ip_ban` / `ip_unban`) with
  `request_id` when available.
- Phase note [docs/phases/P10_03_ip_bans.md](docs/phases/P10_03_ip_bans.md).

## [0.1.2] – 2026-11-20

### Added

- **P10.2 / E5 JSONL audit sink:** optional `logging.audit_jsonl` append-only
  file (default off) for `startup`, `config_reload`, and `proxy_deny` events;
  includes `request_id` on denials when available; size-based rotate via
  `audit_jsonl_max_bytes`.
- Phase note [docs/phases/P10_02_jsonl_audit.md](docs/phases/P10_02_jsonl_audit.md).

## [0.1.1] – 2026-11-20

### Added

- **P10.1 Request-ID:** generate/propagate `x-request-id` (configurable) on each
  proxied request; inject as HTTP header **after** outbound PROXY framing; echo
  on responses; include `request_id` in proxy logs (`logging.request_id`,
  `logging.request_id_header`).
- Roadmap [docs/ROADMAP_P10.md](docs/ROADMAP_P10.md) and phase note
  [docs/phases/P10_01_request_id.md](docs/phases/P10_01_request_id.md).

## [0.1.0] – 2026-11-20

### Added

- Initial SeDat reverse-proxy implementation (HTTP/1.1 + HTTP/2, TLS/ACME,
  PROXY protocol, hardening, admin socket, P09 ops extras).
