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

## Let’s Encrypt DNS-01 (schnell & praxisnah)

Anleitung für **eine Website (feste Hostnamen)** und für eine **komplette Domain inkl. Wildcard**. Primär Linux; Secrets nie in Git.

**Primärer Betriebsweg:** `dns_provider = "file"` — SeDat schreibt Challenge-Zeilen
in eine Datei; der Betreiber übernimmt sie als **TXT** in die eigene Zone
(Zone-File, `$INCLUDE` oder manueller Record). Repo-Default:
`acme.enabled = false` (bewusst einschalten).

**Zweiter Weg (optional):** Cloudflare-API oder Webhook zur Automatisierung.

Ausführliche Betriebsanleitung: **[ACME_DNS01_AUSFUEHRLICH.md](ACME_DNS01_AUSFUEHRLICH.md)**.  
Lokales Lab mit Hand-TXT: **[examples/lab_ppc_at/](../examples/lab_ppc_at/)**.

Voraussetzungen: SeDat installiert ([INSTALL.md](INSTALL.md)). DNS-01 braucht **kein** HTTP-01 und **kein** Port 80 für die Challenge. Port **443** brauchst du nur, wenn Clients die Website erreichen sollen – nicht für die Ausstellung selbst.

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

## Ohne öffentliche IP?

| | |
|--|--|
| Zertifikat (DNS-01) | **Ja** – Let’s Encrypt prüft nur den öffentlichen **TXT**. Dein Host muss nicht aus dem Internet erreichbar sein. |
| Website von außen | **Nein** ohne öffentliche Adresse oder Tunnel. |
| Website lokal / LAN | **Ja** (Hosts-Datei oder interner DNS → private IP). |

---

## 1. Empfohlener Einstieg: manueller DNS (`file`)

Kein API-Token. SeDat schreibt die Challenge in eine Datei; du trägst den TXT am eigenen DNS-Server ein.

```toml
[acme]
enabled = true
directory = "staging"          # zuerst Staging!
email = "admin@example.com"
domains = ["www.example.com"]
dns_provider = "file"
dns_file = "/var/lib/sedat/acme-dns-challenge.txt"
# Zeit zum Eintragen + Propagieren, bevor SeDat die CA „ready“ meldet
dns_propagation_wait_secs = 180
ari = true
renew_days_before = 30
```

Apex + Wildcard:

```toml
domains = ["example.com", "*.example.com"]
# beide TXT-Werte stehen parallel unter _acme-challenge.example.com
```

### Ablauf

1. Config validieren, Prozess **neu starten** (ACME enable-from-cold).  
2. Logs und `dns_file` beobachten – SeDat schreibt Zeilen wie:

   ```text
   _acme-challenge.www.example.com. IN TXT "…"
   ```

3. Am autoritativen DNS einen **TXT** mit genau diesem Wert anlegen (Zonensuffix nicht doppelt anhängen).  
4. Innerhalb von `dns_propagation_wait_secs` öffentlich prüfen:

   ```bash
   dig +short TXT _acme-challenge.www.example.com @8.8.8.8
   ```

5. Nach der Wartezeit meldet SeDat die Challenges ready und holt das Zertifikat. Alte TXT danach löschen.

Mit eigenem DNS bleibt `file` der **Hauptweg** auch in Produktion: bei jeder
Ausstellung/Renewal die neuen Zeilen aus `dns_file` in die Zone übernehmen und
alte Challenge-TXT entfernen. Wer die Zone ohnehin per Datei pflegt, kann
`$INCLUDE` auf `dns_file` legen (Rechte und Reload des Nameservers beachten).

Cloudflare oder Webhook nur, wenn die Zone dort liegt und API-Automation gewünscht
ist — nicht der Default.

Lab-Checkliste: [examples/lab_ppc_at/README.md](../examples/lab_ppc_at/README.md).

---

## 2. Staging prüfen, dann Production

```bash
echo cert | socat - UNIX-CONNECT:/run/sedat/admin.sock
sudo journalctl -u sedat -e | grep -i acme
echo | openssl s_client -connect www.example.com:443 -servername www.example.com 2>/dev/null \
  | openssl x509 -noout -issuer -subject -dates
```

Staging-Zerts sind im Browser untrusted – erwartet. Danach:

1. `directory = "production"`  
2. **Restart** (nicht nur Reload)  
3. TXT-Schritte erneut (neuer Challenge-Wert)

---

## 3. Optional: Cloudflare (API)

Wenn die Zone bei Cloudflare liegt und du Automatisierung willst (`dns_provider = "cloudflare"`).

1. API-Token: Zone → DNS → **Edit**, Zone → Zone → **Read**, nur diese Zone.  
2. Env `SEDAT_CLOUDFLARE_API_TOKEN` (nicht committen).  
3. `dns_propagation_wait_secs = 0` (API ist schnell genug).  
4. Config analog zu Abschnitt 1, nur Provider Cloudflare.

```toml
dns_provider = "cloudflare"
# SEDAT_CLOUDFLARE_API_TOKEN=…
dns_propagation_wait_secs = 0
```

---

## 4. Optional: Webhook

Eigenes DNS-Skript (PowerDNS, Route53, …):

```toml
dns_provider = "webhook"
dns_webhook_url = "https://hooks.example.com/dns01"
# SEDAT_DNS_WEBHOOK_BEARER oder dns_webhook_bearer
```

SeDat `POST`et JSON mit `action` / `domain` / `fqdn` / optional `token`; Endpoint muss **2xx** liefern. Details: [phases/P13_02_dns_providers.md](phases/P13_02_dns_providers.md).

---

## Checkliste

1. `directory = "staging"`, passende `domains`.  
2. Primär **`file`** + `dns_propagation_wait_secs` (z. B. 180) und TXT in die Zone;
   optional Cloudflare/Webhook nur als zweiter Weg.  
3. `--validate` → **Restart**.  
4. TXT setzen / API abwarten → `cert` / Logs.  
5. `production` → Restart + erneute Challenge.  
6. `ari = true`, Monitoring über Admin/`cert`.

## Troubleshooting

| Symptom | Typische Ursache |
|---------|------------------|
| Challenge timeout | TXT nicht öffentlich; zu spät gesetzt; `dns_propagation_wait_secs` zu kurz |
| Nur Wildcard, Apex rot | `example.com` fehlt in `domains` |
| Staging ok, Production fail | Rate-Limit; noch Staging-directory; Restart vergessen |
| Reload ändert ACME nicht | enable-from-cold → **Restart** |
| Viele TXT / große Antwort | Alte Challenge-TXT löschen |
| Cloudflare „no active zone“ | Nur relevant bei API-Provider: Zone/Token-Scope |

## Sicherheit

- API-Tokens (falls Cloudflare/Webhook) nicht ins Git; Prefer Env / `0600`.  
- SeDat terminiert TLS; Backend intern ([CONNECTION.md](CONNECTION.md)).  
- PQC-Key-Exchange ist unabhängig von DNS-01 ([PQC.md](PQC.md)).

## Verwandte Doku

- [CONFIG.md](CONFIG.md) · [INSTALL.md](INSTALL.md) · [OPERATIONS.md](OPERATIONS.md) · [TROUBLESHOOTING.md](TROUBLESHOOTING.md)  
- [examples/config/full.example.toml](../examples/config/full.example.toml)  
- [examples/lab_ppc_at/](../examples/lab_ppc_at/) · [examples/acme_staging/README.md](../examples/acme_staging/README.md)  
- Let’s Encrypt: [Challenge Types – DNS-01](https://letsencrypt.org/docs/challenge-types/)
