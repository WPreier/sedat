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

## Installation

Zielplattform ist **Linux** (systemd oder Docker). Entwicklung unter Windows:
siehe [DEV_SETUP.md](DEV_SETUP.md) (WSL2 / Docker).  
Für Updates einer bestehenden Installation: [UPDATE.md](UPDATE.md).  
Bei Problemen während oder nach der Installation: [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

---

## Voraussetzungen

| Komponente | Linux (Build aus Source) | Linux (fertiges Binary) | Docker |
|------------|--------------------------|-------------------------|--------|
| Betriebssystem | Linux (Kernel >= 5.13 für Landlock empfohlen) | Linux (passende glibc) | Linux / WSL2 |
| Rust Toolchain | `rustup` (MSRV **1.75**, empfohlen aktuell stabil) | — | — |
| Build-Werkzeuge | `cmake`, `gcc`/`build-essential`, `pkg-config` (`aws-lc-rs` braucht `cmake`) | — | Docker Engine / Compose |
| Hilfstools (Betrieb) | `socat` oder `nc` (Admin-Socket), `openssl` (TLS-Prüfung) | `socat` / `nc` | — |

Auf Debian/Ubuntu Build-Abhängigkeiten installieren:

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config git socat ca-certificates
```

---

## Variante A — Linux mit systemd (empfohlen für Produktion)

### 1. Bauen

```bash
git clone https://github.com/WPreier/sedat.git
cd sedat
cargo build --release
```

Mit experimentellem HTTP/3 (optional):

```bash
cargo build --release --features http3
```

Binary installieren:

```bash
sudo install -m 0755 target/release/sedat /usr/local/bin/sedat
sedat --version
```

### 2. Systembenutzer und Verzeichnisse

```bash
sudo useradd --system --home-dir /var/lib/sedat --shell /usr/sbin/nologin sedat
sudo install -d -o root -g root -m 0755 /etc/sedat
sudo install -d -o sedat -g sedat -m 0750 /var/lib/sedat
sudo install -d -o sedat -g sedat -m 0750 /run/sedat
```

Optional für Gruppen-Zugriff auf den Admin-Socket (`server.admin_group`, Modus `0660` statt `0600`):

```bash
sudo groupadd --system sedat-admin
sudo usermod -aG sedat-admin <operator-user>
```

### 3. Konfiguration anlegen und prüfen

Als Vorlage dient [examples/config/full.example.toml](../examples/config/full.example.toml)
(oder einmalig `sudo sedat --config /etc/sedat/sedat.toml --resetconfig`):

```bash
sudo cp examples/config/full.example.toml /etc/sedat/sedat.toml
sudo chmod 0640 /etc/sedat/sedat.toml
sudo chown root:sedat /etc/sedat/sedat.toml
sudo $EDITOR /etc/sedat/sedat.toml
```

Mindestens anpassen:
- `[server]`: `listen`, `listen_tls`, `http_redirect_listen`, `user = "sedat"`, `group = "sedat"`, `state_dir = "/var/lib/sedat"`, `admin_socket = "/run/sedat/admin.sock"`.
- `[[routes.hosts]]`: eigene Domains und erreichbare Upstreams (z. B. Seda).
- `[tls]` / `[acme]`: TLS ist immer an. Ohne PEM-Paar startet SeDat mit dem Bootstrap-Zertifikat `sedat.ppc.at`. **`acme.enabled` ist standardmäßig aus.** Für Let’s Encrypt zuerst Staging, Primärweg `dns_provider = "file"` (TXT in die eigene Zone); Cloudflare/Webhook nur optional ([ACME_DNS01.md](ACME_DNS01.md)). Host `kmbhelp`: [DEPLOY_KMBHELP.md](DEPLOY_KMBHELP.md).
- `[server]` Admin-Token: für Produktion ein zufälliges Token erzeugen (Modus `0600`):

```bash
umask 077
openssl rand -hex 32 | sudo tee /var/lib/sedat/admin.token >/dev/null
sudo chown sedat:sedat /var/lib/sedat/admin.token
```

Konfiguration rein lesend validieren (verändert keine Dateien):

```bash
sudo sedat --config /etc/sedat/sedat.toml --validate
```

Erwartung: `config OK (schema_version=1)`.

### 4. systemd-Unit installieren und starten

```bash
sudo cp deploy/sedat.service /etc/systemd/system/sedat.service
sudo systemctl daemon-reload
sudo systemctl enable --now sedat
sudo systemctl status sedat --no-pager
```

**Startreihenfolge (Sicherheit):**
1. SeDat startet über `deploy/sedat.service` (`Type=notify`, `WatchdogSec=30`) mit `CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_CHOWN`.
2. Ein-threaded werden alle Listener gebunden (HTTP, HTTPS, Redirect, ggf. Metrics-Sidecar, HTTP/3 UDP, Admin-Unix-Socket inkl. ACL).
3. `state_dir` wird auf `server.user` gechown-t (da systemd `StateDirectory=sedat` bei `User=root` auf `root:root` zurücksetzt).
4. SeDat führt den **Privilege-Drop** auf `server.user`/`server.group` durch (`setgroups([])`, `setgid`, `setuid`, `PR_SET_DUMPABLE=0`).
5. Noch vor dem Start der Tokio-Worker werden **Landlock** und **Seccomp-BPF** installiert, sodass alle Worker-Threads die Sandbox erben.
6. Erst wenn alle Listener aktiv sind, meldet SeDat `READY=1` an systemd und sendet laufend `WATCHDOG=1`.

### 5. Funktionsprüfung nach der Installation

```bash
# Admin-Selbsttest (ohne Token; mit Token zuerst AUTH <token> senden)
printf 'selftest\n' | sudo socat - UNIX-CONNECT:/run/sedat/admin.sock

# Readiness & Status
printf 'ready\nstatus\n' | sudo socat - UNIX-CONNECT:/run/sedat/admin.sock
```

Erwartung:
- `OK selftest` (inkl. `PASS hardening_runtime`, `PASS tls_pq_kx`, `PASS restart_required`)
- `OK ready`

---

## Variante B — Docker / Docker Compose

### Image bauen

```bash
docker build -f deploy/Dockerfile -t sedat:0.3.1 .
```

Das Image nutzt Multi-Stage (`rust:bookworm` mit `cmake` → `debian:bookworm-slim`),
läuft als unprivilegierter Benutzer `sedat` (UID `10001`) und exponiert Ports
`8080` und `8443`.

### Einzelcontainer starten

```bash
mkdir -p ./state
docker run -d --name sedat \
  -p 8080:8080 -p 8443:8443 \
  -v "$PWD/sedat.toml:/app/config.toml:ro" \
  -v "$PWD/state:/app/state" \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --read-only --tmpfs /tmp \
  --memory 512m --pids-limit 4096 \
  sedat:0.3.1 --config /app/config.toml --listen 0.0.0.0:8080
```

### Dev-Stack mit Mock-Seda

```bash
docker compose -f docker-compose.dev.yml --profile proxy up --build
```

### Vollständiges Lab mit Seda + DNS-01

Siehe [examples/lab_ppc_at/README.md](../examples/lab_ppc_at/README.md).

---

## Variante C — Mehrere Instanzen auf einem Host

Für parallele Instanzen (z. B. neben einem bestehenden Reverse-Proxy auf
Ausweich-Ports oder getrennten Mandanten) steht die Template-Unit
`deploy/sedat@.service` bereit: siehe [MULTI_INSTANCE.md](MULTI_INSTANCE.md).

---

## Nächste Schritte

- Konfiguration im Detail: [CONFIG.md](CONFIG.md)
- Let’s Encrypt DNS-01 (Site & Wildcard): [ACME_DNS01.md](ACME_DNS01.md)
- Laufender Betrieb, Metriken & Audit: [OPERATIONS.md](OPERATIONS.md)
- Updates & Rollback: [UPDATE.md](UPDATE.md)
- Fehlersuche: [TROUBLESHOOTING.md](TROUBLESHOOTING.md)
