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
# SeDat — Deploy-Runbook `kmbhelp`

Hostspezifisches Runbook für **kmbhelp** (`kmbhelp.kmbcloud.at`,
`192.168.36.55`). Allgemeine Schritte: [INSTALL.md](INSTALL.md) ·
[UPDATE.md](UPDATE.md) · [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

**Nicht** `sedat --resetconfig` auf diesem Host ausführen. Die Repo-Defaults
nutzen OPSEC-Platzhalter (`example.com`). Die produktive TOML lebt nur unter
`/etc/sedat/` und gehört in die Sicherung, nicht in Git.

---

## Layout auf dem Host

| Rolle | Pfad / Port |
|-------|-------------|
| Quellbaum | `/opt/sedat` |
| Binary | `/usr/local/bin/sedat` |
| Hauptconfig | `/etc/sedat/sedat.toml` |
| Lab-Instanz (optional) | `/etc/sedat/instances/lab.toml` · Unit `sedat@lab` |
| State | `/var/lib/sedat` · Lab: `/var/lib/sedat/lab` |
| Admin | `/run/sedat/admin.sock` · Lab: `/run/sedat/lab.sock` |
| Metrics | `127.0.0.1:9090` · Lab: `127.0.0.1:9091` |
| Listener (aktuell) | HTTP `0.0.0.0:80`, TLS `0.0.0.0:443` |
| Redirect | `0.0.0.0:8080` → HTTPS |
| Upstreams | `ppc.at` / `www.ppc.at` → `127.0.0.1:8002` · `malama.at` / `www.malama.at` → `127.0.0.1:8001` |
| Ban-Share | `/var/lib/sedat/shared_bans.json` + `/var/lib/sedat/ban_share.secret` |
| SSH | `root@192.168.36.55` (Key `id_rsa`, `IdentitiesOnly=yes`) |

nginx darf **80/443** nicht mehr halten, solange SeDat dort bindet. Units:
`deploy/sedat.service` und optional `deploy/sedat@.service`.

---

## Vor jedem Deploy

1. Changelog und Restart-Only-Hinweise lesen ([CHANGELOG.md](../CHANGELOG.md),
   [STATUS.md](STATUS.md)).
2. Sicherung anlegen:

```bash
stamp=$(date +%F-%H%M)
cp -a /usr/local/bin/sedat /usr/local/bin/sedat.bak.$stamp
cp -a /etc/sedat/sedat.toml /etc/sedat/sedat.toml.bak.$stamp
test -f /etc/sedat/instances/lab.toml && \
  cp -a /etc/sedat/instances/lab.toml /etc/sedat/instances/lab.toml.bak.$stamp
cp -a /var/lib/sedat /var/lib/sedat.bak.$stamp
/usr/local/bin/sedat --version
```

3. Keine Secrets und keine Host-TOML in Git committen.

---

## Update mit fertigem Paket (empfohlen, ab 0.3.5)

`deploy/update-kmbhelp.sh` erwartet das gebaute Programm `sedat` und
`sedat.sha256` im selben Ordner. Es erkennt alle laufenden Instanzen
(`sedat.service` und `sedat@…`), weil sie dasselbe Programm verwenden.

```bash
sudo bash update-kmbhelp.sh                      # nur prüfen, ändert nichts
sudo bash update-kmbhelp.sh --apply              # sichern, installieren, neu starten
sudo bash update-kmbhelp.sh --rollback <ordner>  # altes Programm zurück
```

`--apply` prüft Prüfsumme und alle Konfigurationen, sichert Programm und
Konfiguration nach `/root/sedat-update-…`, startet die Instanzen nacheinander
neu (die öffentliche zuletzt) und vergleicht die Antworten von `ppc.at`,
`malama.at` und `tfb.ppc.at` mit denen vor dem Update. Bei einem Fehler kommt
das alte Programm automatisch zurück.

---

## Update (Git → Build → Install)

```bash
ssh root@192.168.36.55
cd /opt/sedat
source /root/.cargo/env   # falls nötig

git fetch origin
git checkout main
git pull --ff-only origin main
grep '^version' Cargo.toml

cargo test --lib
cargo build --release
# optional HTTP/3:
# cargo build --release --features http3

./target/release/sedat --config /etc/sedat/sedat.toml --validate
test -f /etc/sedat/instances/lab.toml && \
  ./target/release/sedat --config /etc/sedat/instances/lab.toml --validate

diff -u /etc/systemd/system/sedat.service deploy/sedat.service || true
# bei Bedarf Units übernehmen:
# install -m 0644 deploy/sedat.service deploy/sedat@.service /etc/systemd/system/
# systemctl daemon-reload

systemctl stop sedat
systemctl is-active sedat@lab >/dev/null 2>&1 && systemctl stop sedat@lab || true
install -m 0755 target/release/sedat /usr/local/bin/sedat
systemctl start sedat
systemctl is-enabled sedat@lab >/dev/null 2>&1 && systemctl start sedat@lab || true
```

---

## Nach dem Start prüfen

```bash
/usr/local/bin/sedat --version
systemctl is-active sedat
ss -lnt | grep -E ':(80|443|8080|9090)\b'

printf 'status\nready\nselftest\n' | socat - UNIX-CONNECT:/run/sedat/admin.sock

echo | openssl s_client -connect 127.0.0.1:443 -servername ppc.at 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates

curl -sk -D - -o /dev/null --resolve ppc.at:443:127.0.0.1 https://ppc.at/ | head
journalctl -u sedat -n 50 --no-pager
```

Erwartung: Unit **active**, Listener auf **80** und **443**, Admin `ready` =
`OK ready`. Eine **404** vom Upstream (`8001`/`8002`) bedeutet: SeDat proxied;
Seda/Inhalt ist getrennt zu prüfen.

---

## TLS und ACME auf diesem Host

- TLS ist immer an. Ohne nutzbares Leaf installiert SeDat das Bootstrap-Zertifikat
  `sedat.ppc.at` unter `state_dir` bzw. nutzt vorhandene
  `/etc/sedat/tls/fullchain.pem` + `privkey.pem`, wenn die TOML darauf zeigt.
- **`acme.enabled` bleibt standardmäßig aus** (Repo-Default). Einschalten nur
  bewusst, dann Staging zuerst.
- **Primärer DNS-Weg: `dns_provider = "file"`** — SeDat schreibt BIND-ähnliche
  TXT-Zeilen nach `dns_file`. Die Werte gehören in die autoritative Zone
  (Zone-File / `$INCLUDE` / manuelles TXT). Cloudflare und Webhook sind nur
  optionaler zweiter Weg. Details: [ACME_DNS01.md](ACME_DNS01.md).

Beispiel Staging mit Zone-File:

```toml
[acme]
enabled = true
directory = "staging"
email = "helpdesk@kmbcloud.at"
domains = ["sedat.ppc.at", "ppc.at", "www.ppc.at", "malama.at", "www.malama.at"]
dns_provider = "file"
dns_file = "/var/lib/sedat/acme-dns-challenge.txt"
dns_propagation_wait_secs = 180
ari = true
renew_days_before = 30
```

Ablauf: Config speichern → **`systemctl restart sedat`** (ACME cold enable) →
`dns_file` lesen → TXT in die Zone übernehmen → öffentlich mit `dig` prüfen →
warten bis `dns_propagation_wait_secs` → `cert` am Admin-Socket. Erst danach
`directory = "production"` und erneut Restart.

Wenn ACME aus bleibt, genügt ein gültiges PEM-Paar unter den in der TOML
gesetzten Pfaden; sonst bleibt das Bootstrap-Zertifikat aktiv (Browser warnen).

---

## Config-Regeln für kmbhelp

Mindestinhalt der Hauptinstanz (Auszug, keine Secrets):

```toml
[server]
listen = "0.0.0.0:80"
listen_tls = "0.0.0.0:443"
http_redirect_listen = "0.0.0.0:8080"
state_dir = "/var/lib/sedat"
admin_socket = "/run/sedat/admin.sock"
metrics_listen = "127.0.0.1:9090"
# user/group nach Bedarf; Unit startet als root und droppt, wenn gesetzt

[tls]
enabled = true
# Entweder Pfade setzen:
# cert_path = "/etc/sedat/tls/fullchain.pem"
# key_path  = "/etc/sedat/tls/privkey.pem"
# oder leer lassen → state_dir Leaf / Bootstrap

[acme]
enabled = false   # bewusst true nur mit file/TXT-Plan

[[routes.hosts]]
host = "ppc.at"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:8002"

[[routes.hosts]]
host = "www.ppc.at"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:8002"

[[routes.hosts]]
host = "malama.at"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:8001"

[[routes.hosts]]
host = "www.malama.at"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:8001"
```

Jede Hostzeile ist ein eigener `[[routes.hosts]]`-Block (kein Komma in `host`).

---

## Rollback

```bash
stamp=…   # aus der Sicherung
systemctl stop sedat
install -m 0755 /usr/local/bin/sedat.bak.$stamp /usr/local/bin/sedat
# nur wenn nötig: Config/State aus .bak.$stamp zurück
systemctl start sedat
/usr/local/bin/sedat --version
printf 'ready\n' | socat - UNIX-CONNECT:/run/sedat/admin.sock
```

---

## SemVer auf diesem Host

Nach [ADR-012](DECISIONS.md): Solange die ACME-/Trust-Freigabe offen ist, kommen
Betriebsfixes und Doku als **Patch** (`0.3.x`). Feature-Minor nur bei klar
abwärtskompatiblen Erweiterungen. Major nur bei bewusstem Bruch. Vor dem
Rollout immer `Cargo.toml` / `--version` mit dem erwarteten Tag vergleichen.
