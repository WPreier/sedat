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

## Konfiguration & Lifecycle

SeDat verwendet dieselbe Konfigurations-Philosophie wie Seda: **TOML**,
**Fail-Closed**, **versteckte aktive Kopie** (`0600`) und **exakte
Schema-Version**.

- Kommentiertes Vollbeispiel: [examples/config/full.example.toml](../examples/config/full.example.toml)
- Minimales Dev-Beispiel: [examples/config/good.toml](../examples/config/good.toml)
- Installation & Update: [INSTALL.md](INSTALL.md) · [UPDATE.md](UPDATE.md) · [TROUBLESHOOTING.md](TROUBLESHOOTING.md)

---

## Lifecycle (Fail-Closed)

```text
  Editierbare Datei (z. B. /etc/sedat/sedat.toml)
        │
        ▼  Parse + schema_version + Regex/Semantik-Prüfung
   ┌────┴──────────────────────┐
   │ ungültig                  │ gültig
   ▼                           ▼
  Fehler mit Zeile + Grund    Atomare Kopie → <state_dir>/.sedat.active.toml (0600)
  Vorherige Config bleibt     Prozess übernimmt neue Konfiguration
```

- **Kein stilles Zurückfallen auf Defaults bei Fehlern:** Syntax- oder
  Validierungsfehler brechen den Start ab bzw. lehnen den Live-Reload ab.
- **Aktive Kopie:** `<state_dir>/.sedat.active.toml` wird atomar über eine
  temporäre Datei im Modus `0600` erstellt, per `sync_all` gesichert und
  umbenannt.
- **CLI-Werkzeuge:**
  - `sedat --config PATH --validate`: **rein lesend**; prüft Syntax, Schema und
    Semantik ohne `.sedat.active.toml` zu verändern.
  - `sedat --config PATH --resetconfig`: schreibt die eingebettete
    Standard-Konfiguration, aktiviert sie und beendet sich sauber (startet keine
    Listener).
  - `sedat --config PATH --migrate-config`: überführt eine ältere Schema-Version
    fail-closed auf das aktuelle Schema und beendet sich.

---

## Schema-Referenz (`schema_version = 1`)

### Root & `[server]`

| Feld | Standard | Beschreibung |
|---|---|---|
| `schema_version` | `1` (Pflicht) | Muss exakt der unterstützten Schema-Version (`1`) entsprechen. |
| `server.listen` | `"127.0.0.1:8080"` | Plain-HTTP-Listener (Restart bei Änderung). |
| `server.listen_tls` | `"127.0.0.1:8443"` | HTTPS-Listener (und UDP-Port für HTTP/3; Restart bei Änderung). |
| `server.http_redirect_listen` | `"127.0.0.1:8081"` | HTTP→HTTPS-Redirect-Listener (308 Permanent Redirect für bekannte Hosts; Restart bei Änderung). |
| `server.user` / `server.group` | unset | Zielbenutzer/-gruppe für Privilege-Drop nach Socket-Bind (Linux). |
| `server.state_dir` | `"./state"` | Zustandsverzeichnis (`.sedat.active.toml`, `cert.pem`, `key.pem`, `acme_account.json`). |
| `server.admin_socket` | `"./state/admin.sock"` | Pfad zum Unix-Domain-Admin-Socket. |
| `server.admin_group` | unset | Wenn gesetzt: Socket erhält Modus `0660` + diese Unix-Gruppe; sonst `0600` (nur Eigentümer). |
| `server.admin_token` | `""` | Inline-Token (leer = nur FS-ACL; in Produktion Env/Datei bevorzugen, max. 512 Bytes). |
| `server.admin_token_file` | `""` | Datei mit Admin-Token (Priorität: `SEDAT_ADMIN_TOKEN` > `admin_token_file` > `admin_token`). |
| `server.admin_token_overlap_secs` | `300` | Übergangszeit (Sekunden), in der das alte Token nach `reload-token` noch akzeptiert wird (`0` = harter Schnitt). |
| `server.metrics_listen` | unset | Optionaler Loopback-Prometheus-Sidecar (`127.0.0.1:PORT`, `[::1]:PORT` oder `localhost:PORT`; Nicht-Loopback scheitert bei Validierung; Restart bei Änderung). |

### `[tls]`

The HTTPS listener always starts with a certificate. Configure both PEM paths
or provide cert.pem and key.pem in the state directory. An empty directory
triggers local generation of a self-signed certificate for sedat.ppc.at.
Replace the legacy shared certificate and key before upgrading to 0.3.4.
See [TLS migration](../CHANGELOG.md#034).

| Feld | Standard | Beschreibung |
|---|---|---|
| `tls.enabled` | `true` (in `default_config.toml`) | Kennzeichnet TLS-Betrieb (HTTPS-Listener läuft immer). |
| `tls.require_pq_kex` | `false` | Erzwingt hybrid Post-Quantum KEX (`X25519MLKEM768`, **nur TLS 1.3**, keine klassischen KEX-Gruppen). Änderung wird im Reload fail-closed abgelehnt (**Restart erforderlich**). Details: [PQC.md](PQC.md). |
| `tls.cert_path` | unset | Statischer PEM-Zertifikatspfad (muss immer gemeinsam mit `key_path` gesetzt oder weggelassen werden). Hot-Reload-fähig. |
| `tls.key_path` | unset | Statischer PEM-Private-Key-Pfad. |

### `[acme]`

ACME DNS-01 über `instant-acme` (inkl. RFC 9773 ARI). Anleitung: [ACME_DNS01.md](ACME_DNS01.md).

| Feld | Standard | Beschreibung |
|---|---|---|
| `acme.enabled` | `false` | ACME-Renewal-Loop aktivieren. Kaltstart (`false` → `true`) erfordert **Restart**. |
| `acme.directory` | `"staging"` | `"staging"`, `"production"`, `"pebble"` oder explizite `https://`-Directory-URL (ohne Credentials). |
| `acme.ca_bundle` | unset | Optionales exklusives PEM-CA-Bundle für private ACME-CAs. |
| `acme.email` | `""` | Kontakt-E-Mail für den ACME-Account. |
| `acme.domains` | `[]` | Hostnamen und Wildcards (z. B. `["example.com", "*.example.com"]`; bei `enabled = true` mindestens ein Eintrag). |
| `acme.dns_provider` | `"file"` | `"file"` (manuell), `"cloudflare"` oder `"webhook"`. |
| `acme.dns_file` | `"./state/acme-dns-challenge.txt"` | Zieldatei für Challenge-TXT-Zeilen im `file`-Modus. |
| `acme.dns_propagation_wait_secs` | `0` | Wartezeit (`0..=3600` s) nach Schreiben der TXT-Werte vor CA-Validierung (typisch `180` bei manuellem `file`-DNS). |
| `acme.cloudflare_api_token` | unset | Cloudflare-Token (Env `SEDAT_CLOUDFLARE_API_TOKEN` hat Vorrang). |
| `acme.cloudflare_zone_id` | unset | Optionale Cloudflare Zone-ID (überspringt Zone-Lookup per Name). |
| `acme.dns_webhook_url` | `""` | Pflicht-`https://`-URL bei `dns_provider = "webhook"`. |
| `acme.dns_ca_bundle` | unset | Optionales exklusives PEM-CA-Bundle für den DNS-Webhook. |
| `acme.dns_webhook_bearer` | unset | Optionales Bearer-Token für den Webhook (Env `SEDAT_DNS_WEBHOOK_BEARER` hat Vorrang). |
| `acme.ari` | `true` | Bevorzugt ACME ARI (`renewalInfo`), wenn die CA es unterstützt. |
| `acme.renew_days_before` | `30` | Fallback-Erneuerung in Tagen vor `notAfter` (`1..=90`), wenn ARI nicht verfügbar ist. |

### `[[routes.hosts]]` und `[[routes.hosts.paths]]`

Matching: exakter `host` (case-insensitiv; unbekannte Hosts werden mit `404`
abgelehnt), danach **längster Pfad-Prefix** mit Pfadgrenzen-Prüfung.

| Feld | Standard | Beschreibung |
|---|---|---|
| `host` | Pflicht | Virtual-Host-Name (muss bei HTTPS auch mit TLS-SNI übereinstimmen, sonst `421`). |
| `prefix` | Pflicht | Pfad-Prefix ab `/` (ohne `..`). |
| `strip_prefix` | `true` | `true` entfernt den Prefix vor der Weitergabe (`/api/v1` wird `/v1`). `false` gibt den Originalpfad inklusive Prefix weiter. |
| `proxy_protocol_outbound` | `""` | Leer: `[proxy_protocol].outbound` gilt. `off`, `v1` oder `v2` überschreiben das nur für diese Pfadroute. `https://`-Upstreams senden weiterhin kein PROXY. |
| `upstream` | Pflicht | Einzel-Upstream (`http://host:port` oder `https://host:port`). |
| `upstreams` | `[]` | Optionaler Upstream-Pool (max. 32 Einträge; ersetzt `upstream`, wenn nicht leer). |
| `upstream_policy` | `"first"` | Pool-Auswahl: `"first"`, `"rr"` (`round_robin`/`round-robin`) oder `"random"`. |
| `upstream_health_interval_secs` | `0` | Aktives Health-Probe-Intervall in Sekunden (`0` = aus). |
| `upstream_health_method` | `"tcp"` | Probe-Art: `"tcp"`, `"head"` oder `"get"`. |
| `upstream_health_path` | `"/"` | Pfad für `head`/`get`-Probes (muss mit `/` beginnen, sichtbares ASCII ohne Whitespace/Steuerzeichen). |
| `upstream_health_timeout_secs` | `2` | Timeout je Health-Probe (`> 0`, wenn Intervall `> 0`). |
| `upstream_health_passive` | `true` | Wertet echte Weiterleitungs-Fehler/Erfolge für den Pool-Zustand aus. |
| `upstream_health_fail_threshold` | `3` | Aufeinanderfolgende Transport-/Gateway-Fehler bis `down` (`> 0`). |
| `upstream_health_recover_threshold` | `1` | Aufeinanderfolgende Erfolge bis wieder `up` (`> 0`). |
| `retry_max` | `0` | Zusätzliche Versuche nach erstem Fehlschlag (`0` = kein Retry). |
| `retry_backoff_ms` | `0` | Wartezeit zwischen Retries (ms). |
| `retry_methods` | `[]` | Erlaubte Methoden für Retries (leer = `GET`, `HEAD`; max. 16 Einträge). |
| `upstream_allowlist` | `[]` | Optionaler Peer-Pin (IP, CIDR oder Hostname); fail-closed gegen DNS-Rebinding. |
| `upstream_dns_refresh_secs` | `60` | Re-Resolve-Intervall für DNS/Hostname-Pins (`0` = jedes Connect neu auflösen). |
| `upstream_mtls_cert` / `upstream_mtls_key` | `""` | Optionales mTLS-Client-Zertifikatspaar (nur mit `https://`-Upstreams; beide oder keines). |
| `upstream_mtls_ca` | `""` | Optionale PEM-CA zur Prüfung des HTTPS-Upstream-Zertifikats (leer = `webpki-roots`). |
| `response_headers` | `[]` | Feste Antwort-Header `{ name, value }` (max. 32; nach `[security_headers]` angewendet; Hop-by-Hop verboten). |
| `max_body_bytes` | unset | Routenspezifisches Request-Body-Limit (überschreibt `[limits].max_body_bytes`). |
| `max_response_body_bytes` | unset | Antwort-Body-Limit (`0` = unbegrenzt für SSE/Streaming; unset = wie `max_body_bytes`). |
| `request_timeout_secs` | unset | Routenspezifisches Gesamt-Timeout (überschreibt `[limits].request_timeout_secs`). |
| `response_timeout_secs` | unset | Routenspezifisches Upstream-Antwort-Timeout (Header + Body-Stream). |
| `response_idle_timeout_secs` | unset | Leerlauf-Timeout zwischen Upstream-Body-Chunks (unset = `[limits].idle_timeout_secs`). |
| `client_allowlist` / `client_denylist` | `[]` | IP/CIDR-Clientfilter (nur IPs/CIDRs, keine Hostnamen; Deny vor Allow; Treffer → `403`). |
| `rate_limit_per_ip` / `rate_limit_burst` | unset | Zusätzliches routenspezifisches Token-Bucket je `host+prefix+IP` (`429`, keine separaten Ban-Strikes). |

### `[proxy_protocol]`

| Feld | Standard | Beschreibung |
|---|---|---|
| `outbound` | `"v2"` | Zum Upstream: `"off"`, `"v1"` oder `"v2"` (bei `https://`-Upstreams automatisch übersprungen). Eine Pfadroute kann das mit `proxy_protocol_outbound` überschreiben. |
| `inbound_enabled` | `false` | Inbound PROXY von vorgelagertem Load-Balancer akzeptieren. |
| `inbound_allowlist` | `[]` | Pflicht-CIDRs bei `inbound_enabled = true` (leer → Validierungsfehler). |
| `inbound_placement` | `"before_tls"` | `"before_tls"` oder `"after_tls"` (PP2 über TLS). |

### `[limits]`

| Feld | Standard | Beschreibung |
|---|---|---|
| `max_connections` | `1024` | Max. gleichzeitige Verbindungen (`> 0`; mit `MemoryMax`/`LimitNOFILE` abstimmen). |
| `max_header_bytes` | `16384` | Max. gesamte Header-Größe pro Request (`431`). |
| `max_headers` | `100` | Max. Anzahl Header pro Request (`431`). |
| `max_body_bytes` | `1048576` | Max. Request-/Response-Body-Größe in Bytes (`413`). |
| `request_timeout_secs` | `30` | Gesamt-Timeout für Anfragen (`504`). |
| `idle_timeout_secs` | `60` | Leerlauf-/Header-Lese-Timeout. |
| `rate_limit_per_ip` / `rate_limit_burst` | `100` / `20` | Token-Bucket je verifizierter Client-IP (`429`). |
| `ban_after_rate_limit_strikes` | `20` | Temporäre Sperre nach N Rate-Limit-Ablehnungen in Folge (`0` = aus). |
| `ban_on_attack_strikes` | `1` | Sofort-Sperre nach N Angriffs-Denys (Smuggling, Header-Bomb, Traversal, SNI≠Host mit nicht konfiguriertem Namen; `0` = aus). |
| `ban_duration_secs` | `60` | Sperrdauer in Sekunden (`> 0`, wenn Rate-Limit-Bans aktiv). |
| `ban_extend_while_banned` | `true` | Sliding-TTL: weitere Zugriffe während der Sperre setzen TTL auf `now + ban_duration_secs`. |
| `ban_extend_min_interval_secs` | `1` | Mindestabstand zwischen `ip_ban_extend`-Audit-Einträgen je IP. |
| `ban_share_path` | `""` | Gemeinsame HMAC-geschützte JSON-Sperrdatei für mehrere Instanzen (leer = aus). |
| `ban_share_secret` / `ban_share_secret_file` | `""` | Pflicht-Secret für `ban_share_path` (Env `SEDAT_BAN_SHARE_SECRET` hat Vorrang). |
| `ban_share_poll_secs` | `2` | Abruf-Intervall der geteilten Sperrdatei in Sekunden. |
| `max_h3_connections` / `max_h3_streams` | `512` / `100` | Separate Limits für HTTP/3 (QUIC). |

### `[hardening]`, `[security_headers]`, `[embedded_docs]`, `[experimental]`, `[logging]`

| Sektion / Feld | Standard | Beschreibung |
|---|---|---|
| `hardening.landlock` | `"auto"` | `"auto"`, `"off"` oder `"required"` (Linux-Dateisystem-Sandbox; **Restart** bei Änderung). |
| `hardening.seccomp` | `"auto"` | `"auto"`, `"off"` oder `"required"` (Seccomp-BPF-Syscall-Allowlist; **Restart** bei Änderung). |
| `security_headers.enabled` | `true` | Edge-eigene Browser-Sicherheitsheader (überschreiben Upstream). Leerstring lässt einzelnen Header weg. |
| `security_headers.content_security_policy` | restriktiv (`default-src 'self' …`) | CSP-Wert. |
| `security_headers.strict_transport_security` | `"max-age=31536000; includeSubDomains"` | Nur auf TLS-Antworten gesetzt. |
| `security_headers.permissions_policy` | restriktive Feature-Sperre | Permissions-Policy-Wert. |
| `security_headers.referrer_policy` | `"strict-origin-when-cross-origin"` | Referrer-Policy-Wert. |
| `embedded_docs.enabled` | `true` | Eingebettete Dokumentation unter `sedat_path` (`/sedat`) und `seda_path` (`/seda`). |
| `experimental.h3` | `false` | HTTP/3 (QUIC) aktivieren (Binary braucht `--features http3`; **Restart** bei Änderung). |
| `logging.level` | `"info"` | `error`, `warn`, `info`, `debug` oder `trace`. |
| `logging.request_id` / `request_id_header` | `true` / `"x-request-id"` | Korrelations-ID erzeugen/weiterreichen (nach PROXY-Framing) und im Response spiegeln. |
| `logging.audit_jsonl` | `""` | Append-only JSONL-Audit-Datei (leer = aus; empfohlen unter `state_dir`). |
| `logging.audit_jsonl_max_bytes` | `10485760` | Größen-Rotation nach `*.jsonl.1` (`0` = aus). |
| `logging.audit_jsonl_max_age_secs` | `0` | Alters-Rotation zusätzlich zur Größe (`0` = aus; z. B. `86400` täglich). |

---

## Umgebungsvariablen (Secrets)

Secrets gehören bevorzugt in Umgebungsvariablen oder `0600`-Dateien statt ins
Git-Repository:

| Variable | Zweck |
|---|---|
| `SEDAT_ADMIN_TOKEN` | Admin-Socket (`AUTH`) und Metrics-Sidecar (`Bearer`); überschreibt `admin_token_file` und `admin_token`. |
| `SEDAT_BAN_SHARE_SECRET` | HMAC-Key für `limits.ban_share_path`; überschreibt `ban_share_secret_file` und `ban_share_secret`. |
| `SEDAT_CLOUDFLARE_API_TOKEN` | Cloudflare DNS-01 API-Token; überschreibt `acme.cloudflare_api_token`. |
| `SEDAT_DNS_WEBHOOK_BEARER` | Webhook DNS-01 Bearer-Token; überschreibt `acme.dns_webhook_bearer`. |

---

## SNI-Durchleitung (`[[passthrough]]`)

Leer lassen, wenn jeder Name von SeDat terminiert werden soll. Dann liest der
Annahmepfad keinen ClientHello.

Ein Eintrag gilt für einen exakten, kleingeschriebenen Namen ohne Wildcard.
SeDat reicht die TCP-Verbindung unverändert an `upstream` (`host:port`) weiter.
Dieser Name darf nicht gleichzeitig in `routes.hosts` oder `acme.domains`
stehen. ACME, Sicherheitsköpfe, HTTP-Grenzen, HTTP/3 und Alt-Svc gelten für
ihn nicht. IP-Sperren, Ratenbegrenzung, Allow-/Denylist und
`max_connections` gelten weiter.

`upstream` muss Loopback sein. Ein anderer Host braucht `upstream_allowlist`
mit denselben Pin-Regeln wie eine Route. `proxy_protocol_outbound` ist `off`
oder `v2`. `require_pq_kex` wird für diese Namen nicht erzwungen; Status und
Selftest zeigen `pq: not enforced (passthrough)`.

Beispiel: [examples/passthrough-fleet-telemetry.toml](../examples/passthrough-fleet-telemetry.toml).
Hot-Reload nimmt Einträge auf und entfernt sie. Listen-Adressen und die
Sandbox bleiben davon unberührt.

| Feld | Standard | Bedeutung |
|---|---|---|
| `sni` | — | Exakter Name, kleingeschrieben |
| `upstream` | — | `host:port`, Loopback oder per Allowlist gepinnt |
| `proxy_protocol_outbound` | `off` | `off` oder `v2` vor dem ClientHello |
| `max_connections` | `256` | Gleichzeitige Durchleitungen dieses Namens |
| `connect_timeout_secs` | `5` | Verbindungsaufbau zum Upstream |
| `idle_timeout_secs` | `300` | Leerlauf auf der durchgereichten Verbindung |
| `max_duration_secs` | `3600` | Obergrenze der Verbindung |
| `rate_limit_per_ip` | `0` | Zusätzlicher Eimer für neue Verbindungen; `0` nutzt nur `[limits]` |
| `client_allowlist` / `client_denylist` | leer | IP oder CIDR |
| `upstream_allowlist` | leer | Leer = nur Loopback |

---

## Verwandte Dokumentation

- [INSTALL.md](INSTALL.md) · [UPDATE.md](UPDATE.md) · [OPERATIONS.md](OPERATIONS.md) · [TROUBLESHOOTING.md](TROUBLESHOOTING.md)
- [ACME_DNS01.md](ACME_DNS01.md) · [PQC.md](PQC.md) · [MULTI_INSTANCE.md](MULTI_INSTANCE.md)
