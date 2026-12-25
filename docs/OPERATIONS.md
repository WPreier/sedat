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

## Betrieb (Operations)

Diese Anleitung beschreibt den laufenden Betrieb von SeDat: Admin-Socket,
Prometheus-Metriken, Health-/Readiness-Checks, IP-Sperren, Audit-Logging,
Ressourcen-Dimensionierung und Härtung.

- Erstinstallation: [INSTALL.md](INSTALL.md)
- Updates & Rollback: [UPDATE.md](UPDATE.md)
- Konfigurationsreferenz: [CONFIG.md](CONFIG.md)
- Fehlersuche: [TROUBLESHOOTING.md](TROUBLESHOOTING.md)
- Mehrere Instanzen: [MULTI_INSTANCE.md](MULTI_INSTANCE.md)

---

## 1. Admin-Unix-Socket (Control Plane)

SeDat stellt **keine** öffentliche HTTP-Admin- oder Metrics-API bereit. Die
Steuerung erfolgt ausschließlich über den lokalen Unix-Domain-Socket
(`server.admin_socket`, Standard `/run/sedat/admin.sock`).

### Zugriff & Schutz

- **Dateisystem-ACL:** Standardmäßig Modus `0600` (nur Eigentümer `server.user` / `root`). Mit `server.admin_group = "sedat-admin"` setzt SeDat `0660` + diese Gruppe. Schlägt die ACL fehl, entfernt SeDat den Socket und startet nicht (fail-closed).
- **Capability-Token (empfohlen für Produktion):** Über `SEDAT_ADMIN_TOKEN`, `server.admin_token_file` (`0600`) oder `server.admin_token`. Wenn aktiv, verlangt der Socket vor jedem Befehl (außer `help`/`quit`) `AUTH <token>` (Constant-Time-Vergleich).
- **Protokoll-Härtung:** Zeilenlimit `4 KiB`, Idle-Timeout `30 s`, Verbindungsabbruch nach **5** fehlgeschlagenen `AUTH`-Versuchen. Blockierende Kommandos (`reload`, `reload-token`, `selftest`, `SIGHUP`) laufen außerhalb der Event-Loop (`spawn_blocking`).

### Befehle

| Befehl | Wirkung |
|---|---|
| `AUTH <token>` | Authentifiziert die aktuelle Verbindung (wenn Token konfiguriert). |
| `status` | Version, aktive Verbindungen, Listen-Adresse, TLS-/H3-Status, Upstream-Zähler, ggf. `restart_required=…`. |
| `health` | Liveness: liefert immer `OK healthy` (ggf. mit Hinweis `restart_required=…`). |
| `ready` | Readiness: liefert `OK ready` oder fail-closed `ERR not_ready restart_required=…` bei Boot-Drift. |
| `metrics` | Prometheus-Metriken im Textformat (Zeile `OK metrics` gefolgt vom Body). |
| `upstreams` | Liste aller konfigurierten und überwachten Upstreams (`up` / `down`). |
| `reload` | Validiert `sedat.toml` fail-closed, schreibt `.sedat.active.toml`, aktualisiert Routen, Limits, Ban-Share, Audit, statisches TLS und laufendes ACME; meldet Security-Diff und ggf. `restart_required=…`. Identisch zu `SIGHUP`. |
| `reload-token` | Lädt das Admin-Token ohne Neustart neu; altes Token bleibt `admin_token_overlap_secs` gültig. Lehnt leere neue Token-Quellen fail-closed ab. |
| `cert` | ACME-Directory, letzter Erfolg und letzter Fehler (`OK cert acme=disabled`, wenn ACME aus). |
| `selftest` / `selftest json` | Strukturierter Laufzeit-Selbsttest (Schema, Pfade, Allowlists, Sandbox `hardening_runtime`, `tls_pq_kx`, Upstream-TCP & TLS/mTLS, `restart_required`). |
| `bans` | Aktive temporäre IP-Sperren inkl. Rest-TTL. |
| `unban <ip>` | Hebt die Sperre einer IP sofort auf (wird als `admin_unban` auditiert). |
| `help` / `quit` | Befehlsübersicht / Verbindung schließen. |

Beispiele:

```bash
# Ohne Token (z. B. als root / Mitglied von admin_group)
printf 'status\nready\nselftest\n' | sudo socat - UNIX-CONNECT:/run/sedat/admin.sock

# Mit Admin-Token
printf 'AUTH %s\nreload\n' "$SEDAT_ADMIN_TOKEN" | sudo socat - UNIX-CONNECT:/run/sedat/admin.sock

# Live-Reload via SIGHUP
sudo kill -HUP "$(pidof sedat)"
```

---

## 2. Prometheus-Metriken

Zwei sichere Wege — niemals direkt im Internet exponieren:

1. **Ohne offenen TCP-Port (über Admin-Socket):**
   ```bash
   SEDAT_ADMIN_TOKEN="$TOKEN" ./scripts/prometheus_admin_scrape.sh /run/sedat/admin.sock
   ```
2. **Optionaler Loopback-HTTP-Sidecar (`server.metrics_listen = "127.0.0.1:9090"`):**
   - Validierung lehnt Nicht-Loopback-Adressen ab.
   - Prüft zusätzlich Peer-IP **und** `Host`-Header (Schutz gegen DNS-Rebinding → `403`).
   - Wenn ein Admin-Token konfiguriert ist, ist `Authorization: Bearer <token>` Pflicht (`401` bei Fehlen/Fehler).

   ```bash
   curl -fsS -H "Authorization: Bearer $SEDAT_ADMIN_TOKEN" http://127.0.0.1:9090/metrics
   ```

### Exponierte Metriken (feste Kardinalität)

| Metrik | Typ | Bedeutung |
|---|---|---|
| `sedat_info{version="…"}` | Gauge | Laufende SeDat-Version (`1`). |
| `sedat_uptime_seconds` | Gauge | Prozess-Uptime in Sekunden. |
| `sedat_connections_active` | Gauge | Aktuell aktive Proxy-Verbindungen. |
| `sedat_schema_version` | Gauge | Aktive Config-Schema-Version. |
| `sedat_inbound_proxy_enabled` | Gauge | Inbound PROXY aktiviert (`0`/`1`). |
| `sedat_inbound_proxy_after_tls` | Gauge | Inbound PROXY nach TLS (`0`/`1`). |
| `sedat_bans_active` | Gauge | Anzahl aktuell gesperrter IPs. |
| `sedat_rate_limited_total` | Counter | Durch Rate-Limit abgewiesene Requests. |
| `sedat_ban_hits_total` | Counter | Während aktiver Sperre abgewiesene Requests. |
| `sedat_audit_dropped_total` | Counter | Verworfene JSONL-Audit-Events (Lock/IO-Überlast). |
| `sedat_restart_required{key="…"}` | Gauge | `1`, wenn ein bootgebundener Key nach Reload neu gestartet werden muss (`server.listen`, `server.listen_tls`, `server.http_redirect_listen`, `server.metrics_listen`, `hardening.landlock`, `hardening.seccomp`, `acme.enable`, `experimental.h3`). |
| `sedat_proxy_deny_total{reason="…"}` | Counter | HTTP-Sicherheits- und Fehler-Denys nach Grund (`rate_limit`, `route_rate_limit`, `ip_banned`, `smuggling`, `header_bomb`, `absolute_uri_host_mismatch`, `path_traversal`, `missing_host`, `sni_host_mismatch`, `misdirected_known_host`, `unknown_host_or_path`, `client_net_deny`, `body_too_large`, `upstream_ip_pin`, `upstream_all_down`, `upstream_timeout`, `upstream_error`, `other`). |
| `sedat_proxy_reject_total{reason="…",stage="…"}` | Counter | Pre-HTTP-Ablehnungen von Inbound-PROXY (`untrusted_or_disabled`, `plaintext_when_after_tls`, `malformed`, `other` × `plaintext`, `after_tls`, `other`). |
| `sedat_upstream_up{upstream="…"}` | Gauge | Erreichbarkeit je Upstream-Pool-Mitglied (`1` = up, `0` = down). |

### Empfohlene Alerts

```promql
# Bootgebundene Config-Änderung wartet auf Neustart
max(sedat_restart_required) == 1

# Mindestens ein Upstream ist down
sedat_upstream_up == 0

# Audit-Sink verliert Events
rate(sedat_audit_dropped_total[5m]) > 0

# Angriffs- oder Smuggling-Spitzen
sum(rate(sedat_proxy_deny_total{reason=~"smuggling|header_bomb|path_traversal|sni_host_mismatch"}[5m])) > 0
```

---

## 3. Temporäre IP-Sperren & Ban-Share

SeDat kombiniert Token-Bucket-Rate-Limits mit automatischen temporären
IP-Sperren (HTTP **403**):

- **Rate-Limit-Sperre:** Nach `limits.ban_after_rate_limit_strikes` (Standard `20`) aufeinanderfolgenden Rate-Limit-Ablehnungen wird die Client-IP für `ban_duration_secs` (Standard `60 s`) gesperrt. `0` deaktiviert diesen Auslöser.
- **Angriffs-Sperre (Fail2ban-artig):** Nach `limits.ban_on_attack_strikes` (Standard `1`) Ablehnungen der Angriffsklasse (Smuggling, Header-Bomb, Path Traversal, SNI≠Host mit einem nicht konfigurierten Namen, Absolute-URI-Trick) wird die IP sofort für `ban_duration_secs` gesperrt. `0` deaktiviert diesen Auslöser. Routen-Client-Filter (`client_denylist`/`client_allowlist`) und routenspezifisches Rate-Limit lösen keine Angriffs-Sperren aus.
- **Wiederverwendete Browser-Verbindungen:** Gehören SNI und `Host` beide zu konfigurierten Seiten, antwortet SeDat mit `421` (`misdirected_known_host`), zählt aber keinen Strike. Der Browser baut danach selbst eine neue Verbindung auf.
- **Sliding-TTL:** Mit `ban_extend_while_banned = true` (Standard) verlängert jeder weitere Zugriff einer gesperrten IP die Sperre auf `now + ban_duration_secs`.
- **Manuelle Verwaltung:** `bans` listet aktive Sperren, `unban <ip>` entsperrt sofort.
- **Replikation über Instanzen (Ban-Share):** Über `limits.ban_share_path` + HMAC-Secret (`SEDAT_BAN_SHARE_SECRET` oder `ban_share_secret_file`) teilen mehrere SeDat-Prozesse denselben Sperrbestand über eine atomar geschriebene, mit `flock` synchronisierte JSON-Datei (Maximum der Ablaufzeiten gewinnt). Details: [MULTI_INSTANCE.md](MULTI_INSTANCE.md).

---

## 4. Logging, Request-ID & JSONL-Audit

- **Strukturierte Logs (`tracing`):** Non-blocking über begrenzten Channel; Überlauf verwirft Log-Einträge statt den Request-Pfad zu blockieren. Abruf unter systemd: `sudo journalctl -u sedat -f`.
- **Request-ID:** Standardmäßig aktiv (`logging.request_id = true`, Header `x-request-id`). Ungültige Client-IDs werden ersetzt; die ID wird nach dem PROXY-Header an den Upstream gesendet und in der Antwort (inkl. früher Fehler wie 400/431) zurückgegeben.
- **JSONL-Audit (`logging.audit_jsonl`):** Optionales append-only Sicherheitsprotokoll (SIEM-geeignet) für `startup`, `config_reload` (inkl. Security-Diff und `restart_required`), `proxy_deny`, `proxy_reject`, `ip_ban`, `ip_ban_extend`, `ip_unban`, `admin_unban`, `admin_auth_fail`, `metrics_auth_fail`, `admin_token_reload` und `admin_selftest`. Rotation nach Größe (`audit_jsonl_max_bytes`) und/oder Alter (`audit_jsonl_max_age_secs`) nach `*.jsonl.1`.

---

## 5. Ressourcen-Dimensionierung (`limits` ↔ systemd / Docker)

`deploy/sedat.service` und `docker-compose.dev.yml` sind auf den Standardwert
`limits.max_connections = 1024` abgestimmt. Beim Erhöhen von `max_connections`
(`C`) müssen die cgroup-Grenzen mitwachsen:

| Kennzahl | Faustregel | Standard (`C = 1024`) |
|---|---|---|
| `LimitNOFILE` | `>= 2 × C + 256` (Client + Upstream + Listener/Dateien) | `65535` |
| `MemoryMax` | `>= 128 MiB + C × 350 KiB` | `512M` (`MemoryHigh=384M`) |
| `TasksMax` | `>= C + 64` | `4096` |

---

## 6. OS-Härtung & Sandbox

- **Startreihenfolge:** Alle Sockets (HTTP, HTTPS, Redirect, Metrics, HTTP/3 UDP, Admin-Socket) werden **vor** Privilege-Drop gebunden. Erst danach folgen `setgroups([])`, `setgid`, `setuid`, `PR_SET_DUMPABLE=0`, Landlock und Seccomp-BPF — noch ein-threaded vor dem Start der Tokio-Worker.
- **Landlock (`hardening.landlock`):** Beschränkt Dateizugriffe nach dem Start auf Systembibliotheken, `/etc`, `state_dir`, die Elternverzeichnisse von Config/Certs/Audit/Ban-Share/Admin-Socket sowie `/run`.
- **Seccomp-BPF (`hardening.seccomp`):** Erlaubt nur die für Tokio/hyper/rustls nötigen Syscalls (`deploy/seccomp/sedat.json`); `execve`, `ptrace`, `mount`, `reboot`, `fork`, `memfd_create` liefern `EPERM`.
- **Prüfung:** `selftest` meldet den tatsächlich aktiven Sandbox-Status unter `hardening_runtime`.

---

## 7. Weiterführende Hinweise

- Release-Verlauf: [CHANGELOG.md](../CHANGELOG.md)
- Aktueller Stand & offene Freigabepunkte: [STATUS.md](STATUS.md)
- Sicherheitsmodell & Bedrohungsmatrix: [SECURITY.md](SECURITY.md) · [THREAT_MODEL.md](THREAT_MODEL.md)
- Fehlersuche: [TROUBLESHOOTING.md](TROUBLESHOOTING.md)
