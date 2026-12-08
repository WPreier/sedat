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

## Config & Lifecycle

## Philosophy (aligned with Seda)

- Operator edits a **user-visible** TOML file.
- On successful validation, SeDat writes a **hidden active copy** (e.g. `.sedat.active.toml`, mode `0600`).
- Parse/validation errors report **line number + reason**; the previous active config remains in force.
- `--resetconfig` restores the embedded default config to the user path and re-activates it.
- `schema_version` field enables fail-closed upgrades / migrations (see below).
- Successful reload emits a **security-diff audit** of trust-boundary keys (see P09.7).

## Schema overview

```toml
schema_version = 1

[server]
listen = "0.0.0.0:8080"
listen_tls = "0.0.0.0:8443"
http_redirect_listen = "0.0.0.0:8081"  # optional :80 in prod
user = "sedat"       # Linux privilege drop target (optional)
group = "sedat"
state_dir = "./state"
admin_socket = "./state/admin.sock"  # Unix only
# admin_group = "sedat-admin"        # optional → socket 0660 + group
# admin_token = ""                   # empty = FS ACL only; prefer env/file in prod
# admin_token_file = "./state/admin.token"
# admin_token_overlap_secs = 300     # dual-token window after reload-token (0 = hard cut)
# metrics_listen = "127.0.0.1:9090"  # loopback Prometheus; Bearer if token set (P12.1)

[tls]
enabled = false
# cert_path / key_path for static certs; ACME overrides when enabled

[acme]
enabled = false
directory = "staging"   # or "production" | "pebble" | URL
email = "admin@example.com"
domains = ["example.com"]
# Apex + Wildcard: ["example.com", "*.example.com"] — see docs/ACME_DNS01.md
dns_provider = "file"   # file (manual TXT first) | cloudflare | webhook
dns_file = "./state/acme-dns-challenge.txt"
dns_propagation_wait_secs = 0   # e.g. 180 with file provider for hand-entered TXT
# cloudflare_api_token = ""          # or SEDAT_CLOUDFLARE_API_TOKEN
# cloudflare_zone_id = ""            # optional; else zone name lookup
# dns_webhook_url = "https://hooks.example/dns"  # required for webhook
# dns_webhook_bearer = ""            # or SEDAT_DNS_WEBHOOK_BEARER
ari = true                 # prefer RFC 9773 renewalInfo when CA supports it
renew_days_before = 30     # fallback lead time if ARI unavailable (1..=90)

[[routes.hosts]]
host = "localhost"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"   # recommended default (plaintext)
# upstream = "https://backend.internal:9443"  # optional TLS to upstream
# Pool (S-03): wenn gesetzt, ersetzt die Liste die Einzel-URL für die Auswahl
# upstreams = ["http://10.0.0.1:9080", "http://10.0.0.2:9080"]
# upstream_policy = "first"          # first | rr | random
# upstream_allowlist = ["127.0.0.1", "10.0.0.0/8", "db.internal"]  # IP/CIDR/hostname (gemeinsam)
# upstream_dns_refresh_secs = 60  # DNS cache TTL; 0 = every connect
# Health (S-04); 0 = aus (alle Member „up“):
# upstream_health_interval_secs = 5
# upstream_health_method = "tcp"     # tcp | head | get
# upstream_health_path = "/"
# upstream_health_timeout_secs = 2
# Retry (S-05) nur für idempotente Methoden (default GET/HEAD):
# retry_max = 2
# retry_backoff_ms = 50
# retry_methods = ["GET", "HEAD"]
# Per-Route Rate-Limit (zusätzlich zum globalen [limits]-Bucket):
# rate_limit_per_ip = 10
# rate_limit_burst = 5
# Passive Health (Default an): echte Forward-Ergebnisse → Member up/down
# upstream_health_passive = true
# upstream_health_fail_threshold = 3
# upstream_health_recover_threshold = 1
# upstream_mtls_cert = "./certs/client.crt"   # optional mTLS (both cert+key)
# upstream_mtls_key  = "./certs/client.key"
# upstream_mtls_ca   = "./certs/upstream-ca.crt"  # empty = webpki roots
# Feste Antwort-Header (nach [security_headers]; gleicher Name überschreibt):
# response_headers = [
#   { name = "Cache-Control", value = "no-store" },
#   { name = "Content-Security-Policy", value = "default-src 'none'" },
# ]
# Optionale Limits nur für diese Route (sonst [limits]):
# max_body_bytes = 52428800          # z. B. Downloads
# request_timeout_secs = 120         # Connect + Request + Response-Head
# response_timeout_secs = 600        # Upstream-Antwort (Head + Body-Pump)
# Client-Netzfilter (IP/CIDR; Deny zuerst, dann Allow; leer = alle):
# client_allowlist = ["10.0.0.0/8", "192.168.1.10"]
# client_denylist = ["10.0.0.1"]
# Lange Streams / SSE:
# max_response_body_bytes = 0        # 0 = unbegrenzt (sonst = max_body)
# response_idle_timeout_secs = 60    # Leerlauf zwischen Chunks

[proxy_protocol]
outbound = "v2"          # off | v1 | v2
inbound_enabled = false
inbound_allowlist = []   # CIDRs, only if inbound_enabled
inbound_placement = "before_tls"  # before_tls | after_tls (PP2 over TLS)

[limits]
max_connections = 1024   # align with systemd MemoryMax / LimitNOFILE (P11.5)
max_header_bytes = 16384
max_headers = 100
max_body_bytes = 1048576
request_timeout_secs = 30
idle_timeout_secs = 60
rate_limit_per_ip = 100
rate_limit_burst = 20
ban_after_rate_limit_strikes = 20   # 0 = disable rate-limit→ban
ban_on_attack_strikes = 1           # fail2ban-like: 1st attack deny → ban; 0 = off
ban_duration_secs = 60              # auto-unban TTL (attack + rate-limit bans)
ban_extend_while_banned = true      # slide TTL on hits while banned (P12.2)
ban_extend_min_interval_secs = 1    # audit throttle for ip_ban_extend; 0 = every hit
# ban_share_path = "./state/shared_bans.json"  # P12.6 share across processes/hosts
# ban_share_secret_file = "./state/ban_share.secret"  # or SEDAT_BAN_SHARE_SECRET
# ban_share_poll_secs = 2

[embedded_docs]
enabled = true
sedat_path = "/sedat"
seda_path = "/seda"

[experimental]
h3 = false

[hardening]
landlock = "auto"   # auto | off | required
seccomp = "auto"    # auto | off | required (BPF allowlist; auto falls back to NO_NEW_PRIVS)

[security_headers]
enabled = true
# Empty string omits that header. SeDat overwrites upstream values when enabled.
content_security_policy = "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:"
strict_transport_security = "max-age=31536000; includeSubDomains"  # TLS responses only
permissions_policy = "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
referrer_policy = "strict-origin-when-cross-origin"

[logging]
level = "info"
request_id = true                 # generate/propagate correlation id (default)
request_id_header = "x-request-id"  # HTTP header after PROXY framing
audit_jsonl = ""                  # empty = disabled; e.g. "./state/audit.jsonl"
audit_jsonl_max_bytes = 10485760  # size rotate to *.jsonl.1; 0 = never
audit_jsonl_max_age_secs = 0      # age rotate; 0 = off (e.g. 86400 = daily)
```

## Deploy resource caps (not TOML)

Process memory/PID/FD ceilings live in the systemd unit / Compose, not in
`sedat.toml`. Defaults: `MemoryMax=512M`, `LimitNOFILE=65535`, `TasksMax=4096`
— sized for default `limits.max_connections = 1024`.

Sizing formulas (`LimitNOFILE ≥ 2×C+256`, memory rule of thumb):
[OPERATIONS.md](OPERATIONS.md) and
[phases/P11_05_limits_cgroup_sizing.md](phases/P11_05_limits_cgroup_sizing.md).
Unit keys: [phases/P10_10_systemd_memory.md](phases/P10_10_systemd_memory.md).

## Validation

All client-visible string fields (hosts, paths, header names, upstream URLs) are validated with **regex** and semantic checks. Failures are fail-closed.

Additional P09 / P10 rules:

- `metrics_listen` must be loopback (`127.0.0.1` / `::1` / `localhost`) when set.
- `inbound_placement` must be `before_tls` or `after_tls`.
- `hardening.landlock` / `seccomp` must be `auto` | `off` | `required`.
  Seccomp installs the built-in BPF profile on Linux; see [phases/P10_09_seccomp_bpf.md](phases/P10_09_seccomp_bpf.md).
- Inbound PROXY still requires a non-empty allowlist when enabled.
- `logging.request_id_header` must be a valid HTTP token (alphanumeric / `-`).
- `logging.audit_jsonl` must be empty or a local file path (no URL schemes).
- `audit_jsonl_max_age_secs` (default `0`) enables age-based rotate beside size.
- `ban_duration_secs` must be `> 0` when `ban_after_rate_limit_strikes > 0`.
- `ban_extend_while_banned` (default `true`) refreshes ban TTL on each hit while
  banned; `ban_extend_min_interval_secs` (default `1`) throttles `ip_ban_extend`
  JSONL (TTL still slides every hit).
- `ban_share_path` (default empty = off) enables file-backed replica ban sync;
  requires `SEDAT_BAN_SHARE_SECRET` / `ban_share_secret_file` / `ban_share_secret`
  (fail-closed).
- `server.admin_token` max 512 bytes; `admin_token_file` must be empty or a local path.
- Admin token precedence: `SEDAT_ADMIN_TOKEN` → `admin_token_file` → `admin_token`.
- Live token gate (P12.3): admin `reload-token` refreshes without full process
  restart; `admin_token_overlap_secs` (default 300) keeps the previous token
  valid during rotation; empty sources while auth is on are **fail-closed**.
- `upstream_allowlist` entries must be valid IPs/CIDRs **or hostnames** when set.
- `upstream_dns_refresh_secs` (default `60`) caches upstream + hostname-pin DNS;
  `0` re-queries every connect.
- `upstream` may be `http://` or `https://`. `upstream_mtls_*` requires `https://`;
  cert+key must both be set or both empty; PEM paths must exist when set.
- When `acme.enabled`, `acme.renew_days_before` must be `1..=90`.

## Schema version & migration (fail-closed)

- Current version: **`schema_version = 1`** (`CURRENT_SCHEMA_VERSION` in `src/config/mod.rs`).
- Load path requires an **exact** match; newer/unknown versions refuse to start.
- Helper: `config::migrate_toml` / CLI `sedat --migrate-config` applies the documented path when one exists (today: identity for v1; unknown versions error).
- Upgrade procedure: read [THREAT_MODEL.md](THREAT_MODEL.md) notes → run migrate → `--validate` → reload via admin socket or restart. Never skip `schema_version`.

## CLI

```text
sedat [--config PATH] [--listen ADDR] [--resetconfig] [--validate] [--migrate-config] [--version]
```

- `--validate`: load+validate and exit (non-zero on error).
- `--resetconfig`: write default config and activate.
- `--migrate-config`: rewrite user config through the fail-closed migrator, then exit.
- `--listen`: override `server.listen` for quick demos.

## Hot reload

Unix **SIGHUP** or admin `reload` re-reads the user config (same code path).
On failure, active config is unchanged. On success: routes/proxy settings via
live `ArcSwap`, **limits** + **ban-share** via `Limiter::reconfigure` (invalid
share config keeps the previous store), audit JSONL path/size/age, admin token
gate, **static TLS** cert/key swap when paths are set, and **live ACME knobs**
when the renewal loop was started at boot. Security-diff audit is emitted (P09.7).

**Still needs restart:** listen addresses, Landlock/seccomp, metrics sidecar bind,
and enabling ACME when it was off at process start (no manager to attach).
Admin `status` / successful `reload` append ` restart_required=key,…` when the
live config drifts from the boot snapshot; `selftest` fails check
`restart_required` until the process is restarted (P15.3). Metrics expose
`sedat_restart_required{key="…"}` (0/1) for the same keys (P16.1). JSONL
`config_reload` includes `restart_required: […]` (P16.2).

**Token-only (P12.3):** admin `reload-token` re-reads token sources into the live
gate without reloading routes/certs. Prefer this when rotating secrets. Full
`reload` also refreshes the token gate with the same fail-closed / overlap rules.

## Examples

| Datei | Zweck |
|-------|--------|
| [`examples/config/good.toml`](../examples/config/good.toml) | Minimales gültiges Dev-Beispiel |
| [`examples/config/full.example.toml`](../examples/config/full.example.toml) | Kommentiertes Vollbeispiel (alle Sektionen) |
| [`examples/config/bad_line_12.toml`](../examples/config/bad_line_12.toml) | Absichtlich ungültig (Zeilenfehler) |
| [`examples/config/README.md`](../examples/config/README.md) | Index der Config-Beispiele |

Verwandt: [INSTALL.md](INSTALL.md) · [UPDATE.md](UPDATE.md) · [OPERATIONS.md](OPERATIONS.md).
