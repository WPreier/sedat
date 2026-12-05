# SeDat – Let’s Encrypt DNS-01 (schnell & praxisnah)

Anleitung für **eine Website (feste Hostnamen)** und für eine **komplette Domain inkl. Wildcard**. Primär Linux; Secrets nie in Git.

Ausführliche Betriebsanleitung (Staging→Production, Checks, Troubleshooting):
**[ACME_DNS01_AUSFUEHRLICH.md](ACME_DNS01_AUSFUEHRLICH.md)**.

Voraussetzungen: SeDat installiert ([INSTALL.md](INSTALL.md)), Port **443/tcp** (und optional **80/tcp** nur für HTTPS-Redirect) erreichbar. DNS-01 braucht **kein** HTTP-01 und **kein** Port 80 für die Challenge.

## Welche Variante brauche ich?

| Ziel | `acme.domains` Beispiel | Challenge |
|------|-------------------------|-----------|
| Nur eine Site `www.example.com` | `["www.example.com"]` | ein TXT |
| Apex + www | `["example.com", "www.example.com"]` | TXT je Name (oft zwei) |
| Ganze Domain (Apex + alle direkten Subdomains) | `["example.com", "*.example.com"]` | DNS-01 **Pflicht**; oft **zwei** TXT am gleichen `_acme-challenge.example.com` |

Hinweise:

- `*.example.com` deckt **nicht** `example.com` ab → Apex **zusätzlich** eintragen.
- `*.example.com` deckt **nicht** `a.b.example.com` ab (nur ein Label).
- Wildcard geht bei Let’s Encrypt **nur** mit DNS-01 (nicht HTTP-01).

## Schnellster automatisierter Weg: Cloudflare

Wenn die Zone bei Cloudflare liegt (oder NS dorthin zeigen), ist das der schnellste Pfad in SeDat (`dns_provider = "cloudflare"`).

### 1. API-Token (Least Privilege)

1. Cloudflare Dashboard → **My Profile** → **API Tokens** → **Create Token**.
2. Vorlage „Edit zone DNS“ oder Custom:
   - Zone → DNS → **Edit**
   - Zone → Zone → **Read**
   - Zone Resources → nur die betreffende Zone
3. Token einmalig kopieren; auf dem Server nur als Datei/Env ablegen:

```bash
sudo install -d -m 0750 -o sedat -g sedat /var/lib/sedat
printf '%s\n' 'CF_TOKEN_HIER' | sudo tee /var/lib/sedat/cloudflare.token >/dev/null
sudo chmod 0600 /var/lib/sedat/cloudflare.token
sudo chown sedat:sedat /var/lib/sedat/cloudflare.token
```

Besser Env in der systemd-Unit / Drop-in:

```ini
[Service]
Environment=SEDAT_CLOUDFLARE_API_TOKEN=...
```

### 2a. Nur eine Website (Beispiel `www.example.com`)

`/etc/sedat/sedat.toml` (Auszug):

```toml
schema_version = 1

[server]
listen = "0.0.0.0:80"
listen_tls = "0.0.0.0:443"
http_redirect_listen = "0.0.0.0:80"
user = "sedat"
group = "sedat"
state_dir = "/var/lib/sedat"
admin_socket = "/run/sedat/admin.sock"

[tls]
enabled = true

[acme]
enabled = true
directory = "staging"          # ZUERST staging!
email = "admin@example.com"
domains = ["www.example.com"]
dns_provider = "cloudflare"
# Token lieber per Env SEDAT_CLOUDFLARE_API_TOKEN
# cloudflare_zone_id = ""      # optional; sonst Lookup über Domain-Labels
ari = true
renew_days_before = 30

[[routes.hosts]]
host = "www.example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
```

Validieren und starten:

```bash
sudo -u sedat sedat --config /etc/sedat/sedat.toml --validate
# ACME enable-from-cold → Prozess-Restart (Reload reicht nicht)
sudo systemctl restart sedat
```

DNS muss `www` auf den SeDat-Host zeigen (A/AAAA). TXT setzt SeDat über die API.

### 2b. Komplette Domain inkl. Wildcard

```toml
[acme]
enabled = true
directory = "staging"
email = "admin@example.com"
domains = ["example.com", "*.example.com"]
dns_provider = "cloudflare"
ari = true
renew_days_before = 30
```

Routing: Apex und Catch-all für einen Label-Unterhost – je nach Setup eigene `[[routes.hosts]]` oder ein gemeinsames Upstream. Mindestens:

```toml
[[routes.hosts]]
host = "example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"

# Beispiel: ein konkreter Subhost (andere über *.example.com nur im Zert, Routing separat)
[[routes.hosts]]
host = "app.example.com"
[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
```

**DNS-Verhalten bei Apex+Wildcard:** Let’s Encrypt erzeugt typischerweise zwei Authorizations. Beide DNS-01-Challenges nutzen denselben Namen `_acme-challenge.example.com` mit **unterschiedlichen** TXT-Werten. SeDat (Cloudflare/`file`, ab v0.1.45) hält **beide** Records gleichzeitig; Cleanup entfernt nur eigene Einträge. Mehrere TXT am gleichen Namen sind bei LE üblich.

### 3. Staging prüfen, dann Production

```bash
# Zert / Fehler
echo cert | socat - UNIX-CONNECT:/run/sedat/admin.sock
sudo journalctl -u sedat -e | grep -i acme

# TLS (Staging-Zert wirkt im Browser untrusted – erwartet)
echo | openssl s_client -connect www.example.com:443 -servername www.example.com 2>/dev/null | openssl x509 -noout -issuer -subject -dates
```

Wenn Staging sauber issued/renewed:

1. `directory = "production"` setzen  
2. **Prozess neu starten** (`systemctl restart sedat`) – nicht nur Reload, falls ACME-Loop schon mit Staging gestartet wurde bzw. bei enable-from-cold  
3. Erneut `cert` / Browser prüfen  

Rate-Limits: Production strenger als Staging – deshalb immer Staging zuerst.

## Alternative ohne Cloudflare-API: `file` (manuell / halbautomatisch)

Geeignet zum Lernen oder wenn kein DNS-API-Zugriff existiert. Für Produktion mit Auto-Renew eher Cloudflare oder Webhook.

```toml
[acme]
enabled = true
directory = "staging"
email = "admin@example.com"
domains = ["www.example.com"]
dns_provider = "file"
dns_file = "/var/lib/sedat/acme-dns-challenge.txt"
```

Ablauf:

1. SeDat schreibt Challenge-Daten in `dns_file` (siehe Logs / Dateiinhalt).
2. Du setzt manuell:

   ```text
   _acme-challenge.www.example.com.  IN TXT  "<wert-aus-datei>"
   ```

3. Propagation prüfen:

   ```bash
   dig +short TXT _acme-challenge.www.example.com @8.8.8.8
   ```

4. SeDat setzt die Challenge ready und holt das Zert (Polling/Renew-Loop). Alte TXT danach löschen.

Bei Apex+Wildcard zwei Werte unter `_acme-challenge.example.com` parallel setzen.

## Alternative: generischer `webhook`

Wenn ein anderes DNS-System (Route53-Skript, PowerDNS, eigenes Tool) TXT setzen kann:

```toml
[acme]
dns_provider = "webhook"
dns_webhook_url = "https://hooks.example.com/dns01"
# SEDAT_DNS_WEBHOOK_BEARER oder:
# dns_webhook_bearer = ""
```

SeDat `POST`et JSON mit `action` / `domain` / `fqdn` / optional `token`. Endpoint muss bei Present/Cleanup **2xx** liefern. Details: [phases/P13_02_dns_providers.md](phases/P13_02_dns_providers.md).

## Checkliste „so schnell wie möglich“

1. Zone/API vorbereiten (Cloudflare-Token mit DNS Edit nur für diese Zone).  
2. Config mit `directory = "staging"` und passenden `domains`.  
3. `--validate` → `systemctl restart sedat`.  
4. Logs/`cert` bis Leaf da ist.  
5. `directory = "production"` → Restart.  
6. Auto-Renew: `ari = true` lassen; Fallback `renew_days_before = 30`.  
7. Monitoring: Admin `cert`, Audit-JSONL, optional Metriken.

## Troubleshooting

| Symptom | Typische Ursache |
|---------|------------------|
| Challenge timeout | TXT nicht sichtbar / Propagation; falsche Zone; Token ohne DNS Edit |
| Nur Wildcard, Apex rot im Browser | `example.com` fehlt in `domains` |
| Staging ok, Production fail | Rate-Limit; Account; noch Staging-directory |
| Reload ändert ACME nicht | enable-from-cold / Directory-Wechsel → **Restart** |
| Viele TXT, Validierung fail | Alte Challenge-TXT nicht aufgeräumt (Antwort zu groß) |
| Cloudflare „no active zone“ | Domain zeigt nicht auf CF-Zone; oder Token-Scope |

## Sicherheit

- API-Token **nicht** ins Git; Prefer Env / `0600`-Datei, Owner `sedat`.
- Enger Scope (eine Zone, nur DNS Edit).
- SeDat terminiert TLS; Backend (Seda) nur intern, siehe [CONNECTION.md](CONNECTION.md).
- PQC-Key-Exchange ist **unabhängig** von DNS-01 – siehe [PQC.md](PQC.md).

## Verwandte Doku

- [CONFIG.md](CONFIG.md) – alle ACME-Felder  
- [INSTALL.md](INSTALL.md) – Erstinstallation  
- [OPERATIONS.md](OPERATIONS.md) – ARI, Pebble, Admin  
- [examples/config/full.example.toml](../examples/config/full.example.toml)  
- [examples/acme_staging/README.md](../examples/acme_staging/README.md)  
- Let’s Encrypt: [Challenge Types – DNS-01](https://letsencrypt.org/docs/challenge-types/)
