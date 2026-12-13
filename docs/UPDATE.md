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

## Update, Migration & Rollback

Anleitung zum Aktualisieren einer bestehenden SeDat-Installation ohne Daten-
oder Konfigurationsverlust. Erstinstallation: [INSTALL.md](INSTALL.md).  
Bei Problemen: [TROUBLESHOOTING.md](TROUBLESHOOTING.md).  
Host **kmbhelp**: [DEPLOY_KMBHELP.md](DEPLOY_KMBHELP.md) (kein `--resetconfig`).  
SemVer: [ADR-012](DECISIONS.md).

---

## 1. Vor dem Update sichern

```bash
# Aktuelle Version notieren
sedat --version

# Backup von Binary, Konfiguration und Zustand (inkl. ACME-Account & Zertifikat)
sudo cp -a /usr/local/bin/sedat "/usr/local/bin/sedat.bak.$(date +%Y%m%d-%H%M)"
sudo cp -a /etc/sedat/sedat.toml "/etc/sedat/sedat.toml.bak.$(date +%Y%m%d-%H%M)"
sudo tar -czf "/root/sedat-state-$(date +%Y%m%d-%H%M).tar.gz" /var/lib/sedat
```

Release-Änderungen prüfen: [CHANGELOG.md](../CHANGELOG.md).

---

## 2. Update bei systemd-Installation (Build aus Git)

### 2.1 Quellen aktualisieren und bauen

```bash
cd /pfad/zu/sedat
git fetch --tags origin
git checkout v0.3.0          # oder gewünschter Tag / main
cargo build --release
# Optional mit HTTP/3:
# cargo build --release --features http3
```

Wenn du als unprivilegierter Build-Benutzer baust, danach mit `sudo` installieren.

### 2.2 Schema prüfen und Konfiguration validieren

Vor dem Ersetzen des laufenden Dienstes mit dem **neuen** Binary prüfen:

```bash
sudo ./target/release/sedat --config /etc/sedat/sedat.toml --validate
```

Erscheint `unsupported schema_version …`, zuerst migrieren (fail-closed):

```bash
sudo ./target/release/sedat --config /etc/sedat/sedat.toml --migrate-config
sudo ./target/release/sedat --config /etc/sedat/sedat.toml --validate
```

### 2.3 Binary und systemd-Unit aktualisieren

Prüfen, ob sich `deploy/sedat.service` (bzw. `deploy/sedat@.service`) seit der
letzten Version geändert hat:

```bash
diff -u /etc/systemd/system/sedat.service deploy/sedat.service || true
```

Falls Änderungen übernommen werden sollen:

```bash
sudo cp deploy/sedat.service /etc/systemd/system/sedat.service
# Bei Multi-Instanzen zusätzlich:
# sudo cp deploy/sedat@.service /etc/systemd/system/sedat@.service
sudo systemctl daemon-reload
```

Neues Binary atomar installieren und Dienst neu starten:

```bash
sudo install -m 0755 target/release/sedat /usr/local/bin/sedat
sudo systemctl restart sedat
```

Bei Multi-Instanzen (`sedat@<id>`) die jeweiligen Instanzen einzeln neu starten:

```bash
sudo systemctl restart sedat@<id>
```

---

## 3. Update mit vorkompiliertem Binary

```bash
# Prüfen, dann atomar ersetzen und neu starten
sudo ./sedat-new --config /etc/sedat/sedat.toml --validate
sudo install -m 0755 ./sedat-new /usr/local/bin/sedat
sudo systemctl restart sedat
```

---

## 4. Update unter Docker / Docker Compose

```bash
# Neues Image bauen (oder ziehen)
docker build -f deploy/Dockerfile -t sedat:0.3.0 .

# Konfiguration gegen neues Image validieren
docker run --rm \
  -v "$PWD/sedat.toml:/app/config.toml:ro" \
  sedat:0.3.0 --config /app/config.toml --validate

# Container neu starten (State-Volume bleibt erhalten)
docker compose up -d --force-recreate sedat
```

---

## 5. Konfigurations-Update im laufenden Betrieb (Hot-Reload vs. Restart)

Für reine Konfigurationsänderungen ohne Binary-Update:

```bash
# 1. Änderungen validieren (rein lesend)
sudo sedat --config /etc/sedat/sedat.toml --validate

# 2. Live-Reload auslösen (alternativ: sudo kill -HUP $(pidof sedat))
printf 'reload\n' | sudo socat - UNIX-CONNECT:/run/sedat/admin.sock
```

Bei einem Fehler im Reload bleibt die **vorherige aktive Konfiguration**
unverändert aktiv (fail-closed).

### Was greift live — was braucht einen Neustart?

| Bereich | Hot-Reload (`reload` / `SIGHUP`) | Prozess-Neustart (`systemctl restart`) |
|---|---|---|
| Routen, Upstreams, Pools, Health, Retry, Header, Client-Filter | **Live** | — |
| `[limits]` (Rate-Limit, Bans, Timeouts, Body-Caps, Ban-Share) | **Live** | — |
| `[security_headers]`, `[embedded_docs]`, `[logging]` (`audit_jsonl`, `request_id`) | **Live** | — |
| `[proxy_protocol]` (Outbound & Inbound-Allowlist/Placement) | **Live** | — |
| Statisches TLS (`tls.cert_path` / `tls.key_path`) | **Live** (Hot-Swap) | — |
| ACME-Parameter (wenn ACME bereits beim Start lief) | **Live** | — |
| Admin-Token-Rotation (`reload-token` mit Overlap) | **Live** | — |
| `server.listen`, `listen_tls`, `http_redirect_listen`, `metrics_listen` | Drift (`restart_required`) | **Erforderlich** |
| `hardening.landlock`, `hardening.seccomp` | Drift (`restart_required`) | **Erforderlich** |
| `acme.enabled = true` aus Kaltstart (beim Boot aus) | Drift (`restart_required`) | **Erforderlich** |
| `experimental.h3` umschalten | Drift (`restart_required`) | **Erforderlich** |
| `tls.require_pq_kex` umschalten | Reload abgelehnt (fail-closed) | **Erforderlich** |

Meldet `reload` den Zusatz `restart_required=…`, liefert auch `ready` sofort
`ERR not_ready` und `selftest` markiert `FAIL restart_required`, bis der Prozess
neu gestartet wurde.

---

## 6. Prüfung nach jedem Update

```bash
# 1. Version & systemd-Status
sedat --version
sudo systemctl status sedat --no-pager

# 2. Readiness, Status & kompletter Selbsttest
printf 'ready\nstatus\nselftest\n' | sudo socat - UNIX-CONNECT:/run/sedat/admin.sock

# 3. Zertifikats- und Upstream-Zustand
printf 'cert\nupstreams\n' | sudo socat - UNIX-CONNECT:/run/sedat/admin.sock
```

Checkliste für ein sauberes Update:
- `OK ready` (kein `restart_required`)
- `OK selftest` mit `PASS hardening_runtime`, `PASS tls_pq_kx`, `PASS upstream_tcp`
- Keine unerwarteten Warnungen/Fehler in `sudo journalctl -u sedat -n 50 --no-pager`
- Test-Request gegen mindestens eine produktive Route (`curl -I https://<host>/`)

---

## 7. Rollback

Falls nach dem Update Probleme auftreten:

```bash
# 1. Vorheriges Binary (und ggf. Config-Backup) zurückspielen
sudo install -m 0755 /usr/local/bin/sedat.bak.<zeitstempel> /usr/local/bin/sedat
# Falls Config geändert wurde:
# sudo cp -a /etc/sedat/sedat.toml.bak.<zeitstempel> /etc/sedat/sedat.toml

# 2. Validieren & neu starten
sudo sedat --config /etc/sedat/sedat.toml --validate
sudo systemctl restart sedat

# 3. Status prüfen
printf 'ready\nselftest\n' | sudo socat - UNIX-CONNECT:/run/sedat/admin.sock
```

Ist ein Fehler nur bei einer Konfigurationsänderung aufgetreten, liegt die
zuletzt gültige Konfiguration zusätzlich unter `<state_dir>/.sedat.active.toml`
(Modus `0600`).
