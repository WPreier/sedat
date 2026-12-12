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

## Multi-Instance (ein Port ≈ ein Prozess)

Ausnahme: **Port 80 + 443** bleiben bei der kanonischen Instanz `sedat`
(HTTP-Redirect + HTTPS in einem Prozess). Alle weiteren Listener laufen als
eigene Prozesse mit eigener Config.

## Naming

| Rolle | Name | Beispiel |
|-------|------|----------|
| Haupt-Edge 80/443 | `sedat` | Unit `sedat.service` |
| Weitere Ports | `sedat@<id>` | `sedat@8443`, `sedat@lab` |
| Instanz-ID `<id>` | Port **oder** kurzer Name | `8443`, `api`, `staging` |

Nicht: `sedat2`, `sedat-extra` — immer Template `sedat@…`, damit Logs, Metrics
und Dateipfade einheitlich bleiben.

## Dateipfade

| Artefakt | Hauptinstanz | Weitere Instanz `%i` |
|----------|--------------|----------------------|
| Config | `/etc/sedat/sedat.toml` | `/etc/sedat/instances/%i.toml` |
| State | `/var/lib/sedat/` | `/var/lib/sedat/%i/` |
| Admin-Socket | `/run/sedat/admin.sock` | `/run/sedat/%i.sock` |
| Audit JSONL | `/var/lib/sedat/audit.jsonl` | `/var/lib/sedat/%i/audit.jsonl` |
| Metrics (Loopback) | `127.0.0.1:9090` | `127.0.0.1:90%i` nur wenn `%i` numerisch; sonst feste freie Ports, z. B. 9091, 9092 |
| Ban-Share (gemeinsam) | `/var/lib/sedat/shared_bans.json` | **derselbe Pfad** (+ gleiches Secret) |

Kein Default-`sedat.toml` mehr für Nebeninstanzen: Unit **muss**
`--config /etc/sedat/instances/%i.toml` setzen. Die Hauptunit behält
`/etc/sedat/sedat.toml`.

## systemd

- Haupt: [`deploy/sedat.service`](../deploy/sedat.service)
- Neben: [`deploy/sedat@.service`](../deploy/sedat@.service)

```bash
sudo systemctl enable --now sedat.service          # 80+443
sudo systemctl enable --now sedat@8443.service
sudo systemctl enable --now sedat@lab.service
```

Prometheus-Jobs je Metrics-Port, Label `sedat_instance="8443"` bzw. `"main"`.

## Ban-Share zwischen Prozessen / Maschinen

Alle Instanzen (lokal und remote), die Angreifer gemeinsam sperren sollen,
nutzen **dieselbe** `limits.ban_share_path` + Secret (Volume/NFS oder sync).
Siehe [P12.6](phases/P12_06_shared_ban_state.md) und fail2ban-Verhalten unten.

## Fail2ban-ähnliche Sperre

Siehe [OPERATIONS.md](OPERATIONS.md) „Attack bans“ und Config
`limits.ban_on_attack_strikes` (Default **1** = sofortige Sperre bei erkanntem
Angriff). Entsperren: TTL (`ban_duration_secs`) automatisch, oder manuell
`unban <ip>` am Admin-Socket (propagiert über Ban-Share).

## Praxis: zwei Prozesse auf `edge-01`

Stand Host: **nginx** hält **80/443**; die kanonische SeDat-Hauptinstanz läuft
daher auf Ausweichports (aktuell HTTP **`:81`**, TLS in Config **`:444`**).
Zweite Instanz = eigener Port + eigene Config, gleiches Binary.

### Layout

| Unit | Ports (Beispiel) | Config | Metrics | Admin |
|------|------------------|--------|---------|-------|
| `sedat.service` | `81` (+ optional `444`) | `/etc/sedat/sedat.toml` | `127.0.0.1:9090` | `/run/sedat/admin.sock` |
| `sedat@lab.service` | `8443` (TLS) oder `82` | `/etc/sedat/instances/lab.toml` | `127.0.0.1:9091` | `/run/sedat/lab.sock` |

Beide: `state_dir` getrennt, **gemeinsam** `ban_share_path = "/var/lib/sedat/shared_bans.json"`
+ Secret (`SEDAT_BAN_SHARE_SECRET` oder `ban_share_secret_file`).

### Einmalig / Update auf dem Host

```bash
ssh root@edge-01.example.com   # bzw. root@192.0.2.10
cd /opt/sedat
git fetch origin && git checkout main && git pull --ff-only origin main

# Backup
cp -a /usr/local/bin/sedat /usr/local/bin/sedat.bak.$(date +%F)
cp -a /etc/sedat/sedat.toml /etc/sedat/sedat.toml.bak.$(date +%F)
cp -a /var/lib/sedat /var/lib/sedat.bak.$(date +%F)

# Build + Binary
cargo build --release
systemctl stop sedat
install -m 0755 target/release/sedat /usr/local/bin/sedat
# Units (Haupt + Template); RuntimeDirectory für /run/sedat
install -m 0644 deploy/sedat.service deploy/sedat@.service /etc/systemd/system/
systemctl daemon-reload

# Ban-Share Secret (einmal)
install -d -m 0750 -o root -g sedat /var/lib/sedat
umask 077
openssl rand -hex 32 > /var/lib/sedat/ban_share.secret
chown root:sedat /var/lib/sedat/ban_share.secret
chmod 0640 /var/lib/sedat/ban_share.secret

# In /etc/sedat/sedat.toml unter [limits] ergänzen:
#   ban_on_attack_strikes = 1
#   ban_share_path = "/var/lib/sedat/shared_bans.json"
#   ban_share_secret_file = "/var/lib/sedat/ban_share.secret"
#   ban_share_poll_secs = 2

sedat --config /etc/sedat/sedat.toml --validate
systemctl start sedat
systemctl status sedat --no-pager
/usr/local/bin/sedat --version   # erwartet 0.2.5+
```

### Zweite Instanz (`lab`)

```bash
install -d -m 0750 -o root -g sedat /etc/sedat/instances
install -d -m 0750 /var/lib/sedat/lab
# Vorlage aus Hauptconfig, dann Ports/Pfade anpassen:
cp -a /etc/sedat/sedat.toml /etc/sedat/instances/lab.toml
```

In `/etc/sedat/instances/lab.toml` mindestens:

```toml
[server]
listen = "0.0.0.0:82"
listen_tls = "0.0.0.0:8443"           # greift erst bei tls/acme enabled
# Validierung verlangt eine Adresse; Redirect startet nur bei TLS/ACME:
http_redirect_listen = "127.0.0.1:8082"
state_dir = "/var/lib/sedat/lab"
admin_socket = "/run/sedat/lab.sock"
metrics_listen = "127.0.0.1:9091"
# user/group: wie Hauptinstanz (auf edge-01 oft auskommentiert)

[limits]
ban_on_attack_strikes = 1
ban_share_path = "/var/lib/sedat/shared_bans.json"
ban_share_secret_file = "/var/lib/sedat/ban_share.secret"
ban_share_poll_secs = 2
```

Routes/Hosts der Lab-Instanz eigenständig setzen (nicht dieselben Listener).

```bash
sedat --config /etc/sedat/instances/lab.toml --validate
systemctl enable --now sedat@lab.service
systemctl status sedat sedat@lab --no-pager
ss -lntp | grep -E ':(81|82|444|8443|9090|9091)\b'
echo status | socat - UNIX-CONNECT:/run/sedat/admin.sock
echo status | socat - UNIX-CONNECT:/run/sedat/lab.sock
```

Prometheus: zwei Scrape-Targets `127.0.0.1:9090` und `:9091` mit Label
`sedat_instance="main"` bzw. `"lab"`.

### Hinweise `edge-01`

- **80/443 bleiben bei nginx**, bis SeDat sie übernimmt — dann Hauptinstanz
  auf `0.0.0.0:80` / `:443` umstellen und nginx-vHost abschalten.
- Unit braucht `RuntimeDirectory=sedat` und `ReadWritePaths=… /run/sedat`
  (ab Deploy-Dateien v0.2.5), sonst fehlt `/run/sedat` nach Privilege-Drop.
- ACL-WARN bei admin socket war v0.2.3 (fehlendes `chmod` in seccomp) —
  ab **0.2.4+** behoben.
- Ban-Share außerhalb von `state_dir/%i` braucht **0.2.6+** (Landlock erlaubt
  Secret-Datei RO + Share-Parent RW).
