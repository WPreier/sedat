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

## Mehrere Instanzen auf einem Host (Multi-Instance)

Mehrere SeDat-Prozesse können parallel auf demselben Linux-Host laufen — zum
Beispiel:
- **Hauptinstanz** (`sedat.service`) auf Standard-Ports (`80` / `443`) und eine
  oder mehrere **Zusatzinstanzen** (`sedat@<id>.service`) auf getrennten Ports
  oder für getrennte Mandanten.
- **Parallelbetrieb neben einem bestehenden Reverse-Proxy** (z. B. nginx/Apache
  hält `80`/`443`, während SeDat für Migration oder Test auf Ausweich-Ports wie
  `8080`/`8443` läuft).

---

## Namens- und Pfadkonvention

| Instanz | systemd-Unit | Konfiguration | Zustand (`state_dir`) | Admin-Socket |
|---|---|---|---|---|
| Hauptinstanz | `sedat.service` | `/etc/sedat/sedat.toml` | `/var/lib/sedat` | `/run/sedat/admin.sock` |
| Zusatzinstanz `<id>` | `sedat@<id>.service` | `/etc/sedat/instances/<id>.toml` | `/var/lib/sedat/<id>` | `/run/sedat/admin-<id>.sock` |

**Wichtig:** Jede Instanz braucht eigene, eindeutige Werte für:
- `server.listen`, `server.listen_tls`, `server.http_redirect_listen`
- `server.metrics_listen` (falls aktiviert)
- `server.state_dir` (damit `.sedat.active.toml`, `cert.pem`, `key.pem` und `acme_account.json` sich nicht überschreiben)
- `server.admin_socket`

Beide Units setzen `RuntimeDirectoryPreserve=yes`, damit der Neustart einer
Instanz den Admin-Socket einer anderen Instanz in `/run/sedat/` nicht löscht.

---

## Einrichtung einer Template-Instanz (`sedat@<id>`)

Beispiel für eine Instanz mit der ID `8443` (z. B. zweiter HTTPS-Port `8443`):

### 1. Template-Unit installieren (einmalig)

```bash
sudo cp deploy/sedat@.service /etc/systemd/system/sedat@.service
sudo systemctl daemon-reload
```

### 2. Konfigurationsverzeichnis und TOML anlegen

```bash
sudo install -d -o root -g root -m 0755 /etc/sedat/instances
sudo install -d -o sedat -g sedat -m 0750 /var/lib/sedat/8443
```

Beispiel `/etc/sedat/instances/8443.toml`:

```toml
schema_version = 1

[server]
listen = "127.0.0.1:8080"
listen_tls = "0.0.0.0:8443"
http_redirect_listen = "127.0.0.1:8081"
user = "sedat"
group = "sedat"
state_dir = "/var/lib/sedat/8443"
admin_socket = "/run/sedat/admin-8443.sock"
# Optional: eigener Metrics-Port
# metrics_listen = "127.0.0.1:9091"

[tls]
enabled = true
# cert_path = "/etc/sedat/tls/fullchain.pem"
# key_path  = "/etc/sedat/tls/privkey.pem"

[[routes.hosts]]
host = "app.example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"

[proxy_protocol]
outbound = "v2"
inbound_enabled = false
inbound_allowlist = []

[limits]
max_connections = 1024
rate_limit_per_ip = 100
rate_limit_burst = 20
ban_after_rate_limit_strikes = 20
ban_on_attack_strikes = 1
ban_duration_secs = 60
# Optional: Sperren mit der Hauptinstanz teilen (siehe unten)
# ban_share_path = "/var/lib/sedat/shared_bans.json"
# ban_share_secret_file = "/var/lib/sedat/ban_share.secret"
# ban_share_poll_secs = 2

[hardening]
landlock = "auto"
seccomp = "auto"

[logging]
level = "info"
```

### 3. Validieren und starten

```bash
sudo sedat --config /etc/sedat/instances/8443.toml --validate
sudo systemctl enable --now sedat@8443
sudo systemctl status sedat@8443 --no-pager
```

Prüfung über den Instanz-Admin-Socket:

```bash
printf 'ready\nstatus\nselftest\n' | sudo socat - UNIX-CONNECT:/run/sedat/admin-8443.sock
```

---

## Gemeinsame IP-Sperren zwischen Instanzen (Ban-Share)

Sollen Angriffs- und Rate-Limit-Sperren sofort über alle Instanzen auf dem
Host (oder über ein gemeinsames Netzwerk-Dateisystem) wirken:

1. Einmalig ein HMAC-Secret erzeugen:
   ```bash
   umask 077
   openssl rand -hex 32 | sudo tee /var/lib/sedat/ban_share.secret >/dev/null
   sudo chown sedat:sedat /var/lib/sedat/ban_share.secret
   ```
2. In **allen** teilnehmenden Instanzen denselben Pfad und dasselbe Secret
   eintragen:
   ```toml
   [limits]
   ban_share_path = "/var/lib/sedat/shared_bans.json"
   ban_share_secret_file = "/var/lib/sedat/ban_share.secret"
   ban_share_poll_secs = 2
   ```
3. Beide Units gewähren bereits `ReadWritePaths=/var/lib/sedat /run/sedat`.
   SeDat serialisiert Schreibvorgänge prozessübergreifend per `flock`, prüft die
   HMAC-Signatur beim Lesen und übernimmt stets die längere Ablaufzeit.

Ohne `ban_share_path` führen Instanzen getrennte Sperrlisten. Hinter einem
vorgelagerten Load-Balancer ohne Ban-Share gehören globale IP-Sperren an den
Load-Balancer.

---

## Verwandte Dokumentation

- [INSTALL.md](INSTALL.md) · [UPDATE.md](UPDATE.md) · [OPERATIONS.md](OPERATIONS.md) · [TROUBLESHOOTING.md](TROUBLESHOOTING.md)
- Hostspezifisch: [DEPLOY_KMBHELP.md](DEPLOY_KMBHELP.md)
