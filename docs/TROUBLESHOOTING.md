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

## Fehlersuche & Troubleshooting

Diese Seite hilft bei typischen Problemen in Betrieb, Installation, Update,
ACME, Proxy-Routing und Härtung. Alle Beispiele gehen von einem Standard-Setup
unter Linux (`/etc/sedat/sedat.toml`, `/var/lib/sedat`, `/run/sedat/admin.sock`)
aus; bei Multi-Instanzen (`sedat@<id>`) Pfade entsprechend anpassen.

---

## Schnell-Diagnose (die 5 wichtigsten Befehle)

```bash
# 1. Konfiguration ohne Nebenwirkungen prüfen (rein lesend)
sedat --config /etc/sedat/sedat.toml --validate

# 2. systemd-Status und letzte Start-/Laufzeit-Logs
sudo systemctl status sedat --no-pager
sudo journalctl -u sedat -n 100 --no-pager

# 3. Laufzeit-Selbsttest über den Admin-Socket (mit Token: erst AUTH <token>)
printf 'selftest\n' | sudo socat - UNIX-CONNECT:/run/sedat/admin.sock

# 4. Readiness, Upstreams und aktive IP-Sperren prüfen
printf 'ready\nstatus\nupstreams\nbans\n' | sudo socat - UNIX-CONNECT:/run/sedat/admin.sock

# 5. Belegte Ports und laufende Prozesse prüfen
sudo ss -tulpn | grep -E ':(80|443|8080|8443|9090)\b'
```

Wenn ein Admin-Token gesetzt ist, bei `socat` jeweils `AUTH <token>\n` als erste
Zeile mitschicken:

```bash
printf 'AUTH %s\nselftest\n' "$SEDAT_ADMIN_TOKEN" | sudo socat - UNIX-CONNECT:/run/sedat/admin.sock
```

---

## 1. Start, Konfiguration & CLI

| Symptom / Meldung | Ursache | Lösung |
|---|---|---|
| `config not found: … (use --resetconfig to create a default)` | Angegebene TOML existiert nicht. | Pfad prüfen (`--config /etc/sedat/sedat.toml`) oder einmalig `sedat --config … --resetconfig` ausführen. |
| `TOML parse error at line N: …` | Syntaxfehler in der TOML-Datei (fehlende Anführungszeichen, doppelte Sektion, ungültiger Typ). | Zeile `N` prüfen; `sedat --config … --validate` wiederholen. Beim Live-Reload bleibt die alte aktive Config unangetastet. |
| `validation error at line N: …` | Semantischer Fehler (z. B. `inbound_enabled = true` mit leerer `inbound_allowlist`, ungültige CIDR/URL, `metrics_listen` nicht Loopback, halbes `tls.cert_path`/`key_path`-Paar). | Meldung zeigt Grund und Zeilenhinweis. Korrigieren und erneut `--validate` ausführen. |
| `unsupported schema_version X; supported: 1` | Datei hat unbekannte/alte `schema_version`. | `sedat --config /etc/sedat/sedat.toml --migrate-config` ausführen (fail-closed) und danach `--validate`. |
| `cannot write active configuration …/.sedat.active.toml` | `state_dir` existiert nicht oder gehört dem falschen Benutzer / Read-Only-Dateisystem. | Besitzer/Rechte von `server.state_dir` prüfen; unter systemd `StateDirectory=sedat` und `ReadWritePaths=/var/lib/sedat /run/sedat` prüfen. |
| `--resetconfig` startet keinen Server | Absichtliches Verhalten: `--resetconfig` schreibt die Standard-Config, aktiviert sie und beendet sich sauber. | Danach SeDat normal starten (`systemctl start sedat` oder `sedat --config …`). |

---

## 2. Ports, Berechtigungen & systemd

| Symptom / Meldung | Ursache | Lösung |
|---|---|---|
| `cannot bind … :443: Permission denied` | Prozess startet unprivilegiert ohne `CAP_NET_BIND_SERVICE` auf Port `< 1024`. | Entweder über `deploy/sedat.service` starten (bindet mit `CAP_NET_BIND_SERVICE` und droppt auf `server.user`), oder für unprivilegierte Tests Ports `>= 1024` (`8080`/`8443`) nutzen. |
| `cannot bind … Address already in use` | Ein anderer Dienst (z. B. nginx, Apache, zweite SeDat-Instanz) hält den Port bereits. | Mit `sudo ss -tulpn` Belegung prüfen. Entweder Alt-Dienst stoppen oder SeDat auf Ausweich-Ports konfigurieren ([MULTI_INSTANCE.md](MULTI_INSTANCE.md)). |
| `user 'sedat' not found` / `group 'sedat' not found` | Systembenutzer für Privilege-Drop fehlt. | `sudo useradd --system --home-dir /var/lib/sedat --shell /usr/sbin/nologin sedat` ausführen ([INSTALL.md](INSTALL.md)). |
| systemd meldet `Job for sedat.service failed because a timeout was exceeded` | `Type=notify` wartet auf `READY=1`, aber der Start hängt oder bricht vor dem Bind ab. | `sudo journalctl -u sedat -n 80 --no-pager` lesen. Häufigster Grund: fehlende/ungültige Config, fehlende PEM-Datei oder belegter Port. |
| systemd startet Dienst alle 30 s neu (`watchdog timeout`) | `WatchdogSec=30` aktiv, aber `NOTIFY_SOCKET` nicht erreichbar oder Event-Loop blockiert. | Logs auf `systemd WATCHDOG notify failed` prüfen; sicherstellen, dass `sedat.service` unverändert aus `deploy/sedat.service` stammt und CPU/Memory nicht am Limit (`MemoryMax` / `CPUQuota`) kleben. |
| Nach `systemctl restart` fehlen Schreibrechte in `/var/lib/sedat` | `StateDirectory=sedat` setzt `/var/lib/sedat` bei `User=root` auf `root:root`; SeDat chown-t das Verzeichnis vor dem Drop auf `server.user`. | Prüfen, ob `server.user = "sedat"` in der TOML gesetzt ist und `CapabilityBoundingSet` in der Unit `CAP_CHOWN CAP_SETUID CAP_SETGID` enthält. Bestehende Alt-Dateien im Verzeichnis ggf. einmalig mit `chown -R sedat:sedat /var/lib/sedat` angleichen. |
| `OOMKilled` (`status=9/KILL`) | Speicherverbrauch überschreitet `MemoryMax=` in der Unit. | `limits.max_connections` mit `MemoryMax=` abstimmen (Faustregel: `128 MiB + max_connections × 350 KiB`, siehe [OPERATIONS.md](OPERATIONS.md)). |

---

## 3. Linux-Sandbox (Landlock & Seccomp-BPF)

SeDat bindet alle Sockets **vor** Privilege-Drop und aktiviert Landlock +
Seccomp-BPF noch ein-threaded vor dem Start der Tokio-Worker.

| Symptom / Meldung | Ursache | Lösung |
|---|---|---|
| `landlock required but failed: create_ruleset: Function not implemented` | Kernel unterstützt Landlock nicht (`< 5.13` oder im Container deaktiviert). | Im Container/Alt-Kernel `landlock = "auto"` (Standard) nutzen; `"required"` nur auf Hosts mit Landlock-fähigem Kernel. |
| `seccomp BPF required but failed: …` | Container-Runtime blockiert `seccomp()` oder Architektur ist nicht Little-Endian-Linux. | `seccomp = "auto"` setzen (fällt auf `NO_NEW_PRIVS` zurück) oder Container-Profil `deploy/seccomp/sedat.json` nutzen. |
| `selftest` meldet `hardening_runtime` als `skipped` | Mit `mode = "auto"` wurde die Sandbox mangels Kernel-Support übersprungen. | Kein Fehler bei `auto`; für harte Absicherung Kernel/Container prüfen und danach `required` setzen. |
| `Permission denied` (`EACCES`) nach Start beim Lesen von Zertifikaten/Config/Audit | Pfad lag beim Start außerhalb der von Landlock freigegebenen Pfade (z. B. erst per Reload neu hinzugefügt). | Alle Dateien unter `/etc/sedat/` oder `/var/lib/sedat/` ablegen. Werden neue Pfade außerhalb dieser Verzeichnisse ergänzt, Prozess **neu starten**, damit Landlock sie beim Boot aufnimmt. |
| Syscall liefert `EPERM` unter Seccomp | Ein nicht erlaubter Syscall wurde vom Seccomp-Profil mit `EPERM` blockiert. | Zum Eingrenzen temporär `seccomp = "off"` in einer Testumgebung prüfen und Kernel-Audit (`dmesg` / `ausearch -m seccomp`) auswerten. |

---

## 4. TLS, Zertifikate & Post-Quantum KEX

The HTTPS listener always starts with a certificate. Configure both PEM paths
or provide cert.pem and key.pem in the state directory. An empty directory
triggers local generation of a self-signed certificate for sedat.ppc.at.
Replace the legacy shared certificate and key before upgrading to 0.3.4.
See [TLS migration](../CHANGELOG.md#034).

| Symptom / Meldung | Ursache | Lösung |
|---|---|---|
| Browser zeigt Warnung wegen `sedat.ppc.at` | Bootstrap-Zertifikat ist noch aktiv (weder statisches PEM noch ACME-Zertifikat installiert). | Entweder `[acme]` aktivieren ([ACME_DNS01.md](ACME_DNS01.md)) oder statisches `tls.cert_path` + `tls.key_path` setzen. |
| `TLS certificate file does not exist: … SeDat did not start.` | Statischer Pfad in `[tls]` fehlt oder ist nicht lesbar. | Pfad und Leserechte (`server.user`) prüfen. |
| `tls.cert_path and tls.key_path must both be set or both empty` | Nur einer der beiden Pfade ist gesetzt. | Beide Pfade setzen oder beide entfernen/auskommentieren. |
| `TLS private key file does not exist … will not replace the pair` | In `state_dir` existiert nur `cert.pem` oder nur `key.pem` (halbes Paar). | Absichtlicher Fail-Closed-Schutz. Konsistentes Paar wiederherstellen oder beide Dateien bewusst entfernen, damit SeDat neu initialisiert. |
| HTTP **421 Misdirected Request** (`sni_host_mismatch`) | TLS-SNI stimmt nicht mit dem HTTP-`Host`-Header überein (Schutz gegen Domain Fronting), und mindestens einer der Namen ist nicht konfiguriert. | Client muss passenden SNI senden (z. B. `curl --resolve example.com:443:127.0.0.1 https://example.com/`). |
| HTTP **421** mit `misdirected_known_host` im Audit-Log | Ein Browser hat eine offene HTTP/2- oder HTTP/3-Verbindung für eine andere konfigurierte Seite wiederverwendet, weil das Zertifikat beide Namen abdeckt. | Normal, kein Eingriff nötig: Der Browser wiederholt die Anfrage auf einer neuen Verbindung. Seit 0.3.5 zählt das nicht mehr als Angriff. |
| Seite zeigt beim ersten Aufruf **403**, nach etwa einer Minute geht sie; im Audit-Log steht `sni_host_mismatch` und direkt danach `ip_ban` | SeDat vor 0.3.5 hat die Adresse nach einer wiederverwendeten Browser-Verbindung 60 Sekunden gesperrt. | Auf 0.3.5 aktualisieren. Sofort entsperren: `unban <ip>` am Admin-Socket. |
| Ältere Clients scheitern beim TLS-Handshake (`handshake failure`) | `tls.require_pq_kex = true` erzwingt TLS 1.3 + `X25519MLKEM768` (keine TLS-1.2- oder rein klassischen Clients). | Für breite Browser-/Client-Kompatibilität `require_pq_kex = false` lassen (Hybrid-KEX `X25519MLKEM768` wird trotzdem bevorzugt, mit klassischem Fallback). Änderung erfordert **Prozess-Neustart**. |
| `ERR reload: … tls.require_pq_kex change requires a controlled process restart` | Die KEX-Policy ist prozessweit fest beim Start gebunden. | `sudo systemctl restart sedat` ausführen. |

---

## 5. ACME DNS-01 & ARI

Ausführliche Einrichtung: [ACME_DNS01.md](ACME_DNS01.md) und [ACME_DNS01_AUSFUEHRLICH.md](ACME_DNS01_AUSFUEHRLICH.md).

| Symptom / Meldung | Ursache | Lösung |
|---|---|---|
| ACME startet nach `reload` nicht (`acme=restart_required_to_enable`) | ACME war beim Prozessstart ausgeschaltet; der Renewal-Loop läuft erst nach einem Neustart. | `sudo systemctl restart sedat` ausführen. |
| Challenge-Datei (`dns_file`) bleibt leer | ACME ist deaktiviert oder ein gültiges Zertifikat ist noch nicht zur Erneuerung fällig. | `echo cert \| sudo socat - UNIX-CONNECT:/run/sedat/admin.sock` und `journalctl -u sedat \| grep -i acme` prüfen. |
| Challenge-Timeout im `file`-Modus | TXT-Record war bei Ablauf von `dns_propagation_wait_secs` öffentlich noch nicht sichtbar oder falsch benannt (doppeltes Zonensuffix). | Mit `dig +short TXT _acme-challenge.<domain> @8.8.8.8` prüfen; `dns_propagation_wait_secs` (z. B. `180`–`300`) erhöhen und neu versuchen. |
| Wildcard `*.example.com` gilt nicht für `example.com` | Wildcards decken den Apex nie mit ab. | `domains = ["example.com", "*.example.com"]` eintragen. Beide TXT-Werte gleichzeitig unter `_acme-challenge.example.com` pflegen. |
| Cloudflare-Fehler (`no active zone` / `403`) | Nur relevant, wenn `dns_provider = "cloudflare"` (optionaler Zweitweg). Token fehlt/Scope. | Primärweg ist `file` + Zone-TXT. Bei API: Env `SEDAT_CLOUDFLARE_API_TOKEN`, optional `cloudflare_zone_id`. |
| Webhook-Fehler (`acme.dns_webhook_url requires an absolute HTTPS URI`) | Klartext-`http://` oder URL mit eingebetteten Credentials (`user:pass@`) ist nicht erlaubt. | Echten `https://`-Endpoint nutzen; bei privater CA `acme.dns_ca_bundle = "/pfad/ca.pem"` setzen. |
| Staging klappt, Production scheitert | Noch `directory = "staging"` aktiv, Neustart vergessen oder Let’s-Encrypt-Rate-Limit erreicht. | `directory = "production"` setzen, **neu starten** und `cert` / Logs auf genaue CA-Antwort prüfen. |

---

## 6. HTTP-Statuscodes & Proxy-Fehler

SeDat dokumentiert Ablehnungen im JSONL-Audit (`logging.audit_jsonl`) und im
Prometheus-Counter `sedat_proxy_deny_total{reason="…"}`.

| Status | Audit/Metric `reason` | Bedeutung & Lösung |
|---|---|---|
| **400 Bad Request** | `smuggling`, `absolute_uri_host_mismatch`, `path_traversal`, `missing_host` | Fehlerhafter oder bösartiger Client-Request (z. B. `Content-Length` + `Transfer-Encoding`, `..`/`%2e%2e` im Pfad, fehlender `Host`). Bei normalem Client prüfen, ob ein vorgelagerter Proxy ungültige Header sendet. Hinweis: löst ggf. sofortigen Attack-Ban aus (`ban_on_attack_strikes`). |
| **403 Forbidden** | `ip_banned` oder `client_net_deny` | Client-IP ist temporär gesperrt (`bans` prüfen, ggf. `unban <ip>`) **oder** Route hat `client_allowlist` / `client_denylist`. |
| **404 Not Found** | `unknown_host_or_path` | Kein passender `[[routes.hosts]]`-Host oder Pfad-Prefix konfiguriert (SeDat lehnt unbekannte Hosts fail-closed ab). `Host`-Header und `routes.hosts` abgleichen. |
| **413 Payload Too Large** | `body_too_large` | Request- oder Response-Body überschreitet `limits.max_body_bytes` bzw. das Route-Limit (`max_body_bytes` / `max_response_body_bytes`). Für große Uploads oder SSE/Streams pro Route anpassen (`max_response_body_bytes = 0` für unbegrenzte Streams). |
| **421 Misdirected Request** | `sni_host_mismatch` oder `misdirected_known_host` | TLS-SNI passt nicht zum HTTP-`Host`-Header (siehe Abschnitt 4). |
| **429 Too Many Requests** | `rate_limit` oder `route_rate_limit` | Globales oder routenspezifisches Token-Bucket-Limit überschritten. `rate_limit_per_ip` / `rate_limit_burst` prüfen; hinter einem Load-Balancer sicherstellen, dass Inbound-PROXY aktiv ist, damit nicht alle Clients unter der LB-IP zählen! |
| **431 Request Header Fields Too Large** | `header_bomb` | Header-Gesamtgröße (`max_header_bytes`, Standard 16 KiB) oder Anzahl (`max_headers`, Standard 100) überschritten. |
| **502 Bad Gateway** | `upstream_error` oder `upstream_ip_pin` | Upstream nicht erreichbar, bricht Verbindung ab, TLS/mTLS-Handshake schlägt fehl, oder aufgelöste IP passt nicht zur `upstream_allowlist`. Mit `selftest` und `upstreams` prüfen; bei `https://`-Upstreams mit eigener CA `upstream_mtls_ca` setzen! |
| **503 Service Unavailable** | `upstream_all_down` | Alle Mitglieder im Upstream-Pool sind als `down` markiert (aktive Health-Probes oder passive Fehler-Schwelle). Mit `upstreams` prüfen und Backend-Health/Erreichbarkeit beheben. |
| **504 Gateway Timeout** | `upstream_timeout` | Upstream antwortet nicht innerhalb von `request_timeout_secs` / `response_timeout_secs` / `response_idle_timeout_secs`. Für langsame Endpunkte oder Downloads routenspezifische Timeouts erhöhen. |

---

## 7. PROXY Protocol (Inbound & Outbound)

| Symptom | Ursache | Lösung |
|---|---|---|
| Verbindungen vom Load-Balancer werden kommentarlos gedroppt (`sedat_proxy_reject_total`) | `proxy_protocol.inbound_enabled = false`, LB-IP fehlt in `inbound_allowlist`, oder falsches `inbound_placement` (`before_tls` vs `after_tls`). | `inbound_enabled = true` und exakte LB-CIDRs setzen. Bei PP2-über-TLS `inbound_placement = "after_tls"` wählen. |
| Alle Clients erscheinen unter derselben LB-IP (und triggern gemeinsam Rate-Limits/Bans) | LB sendet kein PROXY Protocol oder SeDat hat `inbound_enabled = false`. | PROXY v2 am LB aktivieren und in SeDat `inbound_enabled = true` + `inbound_allowlist` konfigurieren. |
| Backend (Seda/Mock-Seda) antwortet mit **403** oder Parse-Fehler | SeDat sendet `outbound = "v2"`, aber Backend erwartet reines HTTP (oder vertraut der SeDat-IP nicht). | Bei Backends ohne PROXY-Protocol-Support `proxy_protocol.outbound = "off"` setzen, oder nur für diese Pfadroute `proxy_protocol_outbound = "off"`. Bei Seda/Mock-Seda `TRUST_CIDRS` um die SeDat-IP erweitern. |
| Upstream sieht `/v1` statt `/api/v1` | Standard `strip_prefix = true` entfernt den gematchten Prefix vor der Weitergabe. | Auf der Pfadroute `strip_prefix = false` setzen, wenn der Upstream den Prefix selbst erwartet. |
| Outbound PROXY kommt bei `https://`-Upstream nicht an | Absichtliches Verhalten: Bei `https://`-Upstreams überspringt SeDat Outbound-PROXY, damit TLS-ClientHello zuerst gesendet wird. | Für Seda über privates Netz `http://` + `outbound = "v2"` nutzen ([CONNECTION.md](CONNECTION.md)). |

---

## 8. Rate-Limits, IP-Bans & Ban-Share

| Symptom | Ursache | Lösung |
|---|---|---|
| Eigene Test-IP sofort gesperrt (HTTP 403) | `ban_on_attack_strikes = 1` sperrt nach einem einzelnen Angriffs-Deny (z. B. `..`-Test oder ungültiger `Host`), oder Rate-Limit-Strikes erreicht. | Aktive Sperren mit `bans` anzeigen und sofort aufheben: `echo "unban 203.0.113.10" \| sudo socat - UNIX-CONNECT:/run/sedat/admin.sock`. |
| Sperre läuft scheinbar nie ab | `ban_extend_while_banned = true` (Standard): jeder weitere Request während der Sperre verlängert die TTL auf `now + ban_duration_secs`. | Entweder Client pausieren bis TTL abläuft, manuell `unban <ip>` senden, oder `ban_extend_while_banned = false` setzen. |
| Validation-Fehler zu `ban_share_path` | `ban_share_path` gesetzt, aber kein HMAC-Secret (`SEDAT_BAN_SHARE_SECRET`, `ban_share_secret_file` oder `ban_share_secret`). | Secret setzen (Empfehlung: Datei `0600` oder systemd `EnvironmentFile`). |
| Sperren synchronisieren nicht zwischen zwei Instanzen | Unterschiedliches HMAC-Secret, unterschiedlicher `ban_share_path`, oder fehlende Schreibrechte auf dem gemeinsamen Verzeichnis. | Beide Instanzen müssen exakt denselben Pfad, dasselbe Secret und Schreibrecht auf das Verzeichnis (z. B. `/var/lib/sedat`) haben. |

---

## 9. Admin-Socket, Token & Metrics-Sidecar

| Symptom / Meldung | Ursache | Lösung |
|---|---|---|
| `Permission denied` beim Verbinden auf `/run/sedat/admin.sock` | Socket hat standardmäßig Modus `0600` (nur Eigentümer `sedat` / `root`). | Als `root` / `sudo` zugreifen, oder `server.admin_group = "sedat-admin"` setzen (`0660`) und Operator der Gruppe hinzufügen. |
| `ERR auth required (send AUTH <token> first)` | Admin-Token ist aktiv. | In derselben Verbindung erst `AUTH <token>\n`, dann den Befehl senden. |
| Verbindung bricht nach 5 falschen `AUTH`-Versuchen ab | Absichtlicher Brute-Force-Schutz (`MAX_ADMIN_AUTH_FAILURES = 5`). | Token-Quelle prüfen: Priorität ist `SEDAT_ADMIN_TOKEN` > `admin_token_file` > `admin_token`. |
| `ERR line too long` / `ERR idle timeout` | Befehlszeile überschreitet 4 KiB oder 30 s ohne Zeilenende (`\n`). | Befehl immer mit `\n` abschließen (`printf 'status\n'`). |
| `ERR reload-token: new token sources empty (fail-closed; previous token kept)` | Sicherheitsmechanismus verhindert versehentliches Abschalten der Auth im laufenden Betrieb. | Neues nicht-leeres Token in `admin_token_file` schreiben und `reload-token` wiederholen. |
| `/metrics` liefert **401 Unauthorized** | Admin-Token ist konfiguriert; der Loopback-Sidecar verlangt dasselbe Token. | Header `Authorization: Bearer <token>` mitsenden. |
| `/metrics` liefert **403 Forbidden** | `Host`-Header zeigt nicht auf Loopback (`localhost`, `127.0.0.1`, `[::1]`) — Schutz vor DNS-Rebinding. | Direkt gegen `http://127.0.0.1:9090/metrics` mit Loopback-`Host`-Header scrapen. |

---

## 10. Hot-Reload & `restart_required`

| Symptom | Ursache | Lösung |
|---|---|---|
| `ready` meldet `ERR not_ready restart_required=…` oder `selftest` meldet `FAIL restart_required` | Eine bootgebundene Einstellung wurde per Live-Reload geändert (`server.listen`, `server.listen_tls`, `server.http_redirect_listen`, `server.metrics_listen`, `hardening.landlock`, `hardening.seccomp`, `acme.enable` aus Kaltstart, `experimental.h3`). | Kontrollierten Neustart durchführen: `sudo systemctl restart sedat`. Danach liefert `ready` wieder `OK ready`. |
| `reload` meldet `tls=kept_load_error` | Statische PEM-Datei war ungültig oder nicht lesbar; SeDat hat fail-closed das alte Zertifikat behalten. | PEM-Dateien prüfen (`openssl x509 -in cert.pem -noout -dates`), korrigieren und erneut `reload` senden. |
| `systemctl reload sedat` funktioniert nicht | `sedat.service` nutzt standardmäßig Admin-Socket `reload` oder `SIGHUP` (`kill -HUP <pid>`). | `printf 'reload\n' \| sudo socat - UNIX-CONNECT:/run/sedat/admin.sock` oder `sudo kill -HUP $(pidof sedat)`. |

---

## 11. HTTP/3 (QUIC)

| Symptom | Ursache | Lösung |
|---|---|---|
| Log-Warnung `experimental.h3=true but binary built without feature 'http3'` | Binary wurde ohne `--features http3` gebaut. | Mit `cargo build --release --features http3` neu bauen und installieren. |
| HTTP/3-Clients fallen auf HTTP/2 zurück | UDP-Port (gleich `listen_tls`, z. B. UDP 443) ist durch Firewall/NAT blockiert oder Neustart nach Aktivierung von `experimental.h3` fehlt. | `sudo ss -ulpn \| grep 443` und Firewall (`ufw`/`nftables`) prüfen; nach Aktivierung von `experimental.h3` Prozess neu starten. |

---

## 12. Build & Docker

| Symptom | Ursache | Lösung |
|---|---|---|
| `cargo build` scheitert in `aws-lc-sys` (`cmake not found`) | `aws-lc-rs` benötigt `cmake` zum Bauen. | `sudo apt-get install -y cmake build-essential pkg-config` ([INSTALL.md](INSTALL.md)). |
| Binary auf Ziel-Host meldet `GLIBC_2.38 not found` | Binary wurde auf neuerer Distribution/Builder-Image gebaut als auf dem Zielsystem vorhanden. | Auf derselben Distribution bauen oder `deploy/Dockerfile` nutzen (Builder und Runtime teilen sich `bookworm`). |
| `docker compose` / `cargo` erreicht `crates.io` nicht | Container-DNS-Problem (häufig unter Docker Desktop). | `--dns 8.8.8.8` bzw. Host-DNS prüfen ([DEV_SETUP.md](DEV_SETUP.md)). |

---

## Verwandte Dokumentation

- [INSTALL.md](INSTALL.md) — Erstinstallation & Voraussetzungen
- [UPDATE.md](UPDATE.md) — Updates, Migration & Rollback
- [OPERATIONS.md](OPERATIONS.md) — Admin-Socket, Metriken, Alerts & Audit
- [CONFIG.md](CONFIG.md) — Vollständige Konfigurationsreferenz
- [ACME_DNS01.md](ACME_DNS01.md) — Let’s Encrypt DNS-01 & Wildcards
- [MULTI_INSTANCE.md](MULTI_INSTANCE.md) — Mehrere Instanzen & Ausweich-Ports
