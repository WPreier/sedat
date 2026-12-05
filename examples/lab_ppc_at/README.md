# Testsystem `sedat-lab.ppc.at` – Anleitung (manueller DNS)

Diese Anleitung führt dich Schritt für Schritt von null bis zur erreichbaren Hello-Seite.  
**Standard ist dein eigener DNS-Server: TXT-Einträge trägst du von Hand ein.** Cloudflare ist nur eine optionale Abkürzung am Ende.

Du brauchst: Docker Desktop, Zugriff auf die Zone **ppc.at** (Nameserver / Zoneneditor), PowerShell.

---

## Kurz: Was passiert?

```text
Browser / curl
    → Host-Port 8080 (HTTP) / 8443 (HTTPS) auf deinem PC
      (Container intern weiter 80/443; Windows blockiert oft die echten 80/443)
    → SeDat (HTTPS, Zertifikat von Let’s Encrypt Staging, DNS-01)
    → Seda (Hello-Seite unter /hello/ aus dem Arbeitsspeicher)
```

SeDat schreibt die Challenge-Werte in die Datei  
`examples/lab_ppc_at/state/acme-dns-challenge.txt`.  
Du kopierst daraus einen **TXT**-Eintrag in deinen DNS. Let’s Encrypt prüft nur das öffentliche DNS – **nicht**, ob dein PC aus dem Internet erreichbar ist.

---

## Funktioniert das ohne öffentliche IP?

| Ziel | Ohne öffentliche IP möglich? |
|------|------------------------------|
| **Zertifikat holen** (DNS-01 Staging/Production) | **Ja.** Let’s Encrypt braucht nur den öffentlichen TXT-Eintrag. Dein PC muss dafür **nicht** von außen erreichbar sein. |
| **Seite aus dem Internet testen** (wie ein normaler Besucher) | **Nein.** Ohne öffentliche Adresse (oder Tunnel) kommt kein Fremdnetz an Port 443. |
| **Seite lokal testen** (auf dem Entwicklungs-PC / LAN) | **Ja.** Hosts-Datei oder interner DNS zeigt `sedat-lab.ppc.at` auf `127.0.0.1` bzw. die LAN-IP; Browser/curl lokal. |

**Empfehlung für dein Sicherheitsmodell (keine externe IP):**

1. Am **öffentlichen** DNS von `ppc.at` nur die **TXT**-Challenge setzen (für Let’s Encrypt).  
2. **Keinen** öffentlichen A-Record auf einen PC ohne WAN-IP legen (oder nur eine interne/Dokumentationsadresse – sie hilft Externen ohnehin nicht).  
3. Zum Testen lokal: in der Windows-Hosts-Datei `127.0.0.1 sedat-lab.ppc.at` eintragen und `https://sedat-lab.ppc.at/hello/` am PC öffnen (Staging-Zertifikat: Browser-Warnung bestätigen).

Wenn du später doch von außen testen willst, brauchst du eine erreichbare Adresse (öffentliche IP + Portweiterleitung, oder ein bewusst eingerichteter Tunnel). Das ist **unabhängig** vom Zertifikatsvorgang.

---

## Teil A – Admin: System vorbereiten

### Schritt 1 – Seda-Quellcode holen (einmalig)

Öffne PowerShell:

```powershell
cd "C:\Users\Preier.PPC\Meine Ablage\SeDat\sedat\examples\lab_ppc_at"

if (-not (Test-Path vendor\seda\.git)) {
  git clone --depth 1 https://github.com/WPreier/seda.git vendor\seda
}
```

### Schritt 2 – Zustandsordner anlegen

```powershell
New-Item -ItemType Directory -Force -Path .\state | Out-Null
```

Hier erscheint später die Challenge-Datei. Sie liegt auf dem Host und im Container unter `/var/lib/sedat/`.

### Schritt 3 – Fester Hostname im lokalen DNS / Hosts (für den Besuchertest)

**Ohne öffentliche IP** trage lokal ein (als Administrator):

Datei: `C:\Windows\System32\drivers\etc\hosts`

```text
127.0.0.1  sedat-lab.ppc.at
```

Damit öffnet dein PC `https://sedat-lab.ppc.at/...` gegen Docker auf diesem Rechner.

**Mit LAN-Test von anderen Geräten im gleichen Netz:** statt `127.0.0.1` die LAN-IP des PCs eintragen (Firewall: TCP 80/443 erlauben).

**Optional am öffentlichen DNS** (nur wenn du später von außen erreichbar sein willst):

| Typ | Name | Wert |
|-----|------|------|
| A | `sedat-lab` | öffentliche IPv4 des Servers |

Für reines Zertifikat + lokalen Test ist dieser A-Record **nicht** nötig.

### Schritt 4 – Stack starten

```powershell
cd "C:\Users\Preier.PPC\Meine Ablage\SeDat\sedat\examples\lab_ppc_at"
docker compose up --build -d
docker compose ps
```

Zwei Container: `seda` (Inhalt) und `sedat` (TLS/Proxy).

**Ports auf dem PC:** `http://…:8080` und `https://…:8443` (nicht 80/443).  
Unter Windows sind 80/443 häufig durch Hyper-V/IIS/`excludedportrange` gesperrt – deshalb diese Abbildung. Prüfen mit:

```powershell
netsh interface ipv4 show excludedportrange protocol=tcp
```

Wenn du später echte 80/443 freibekommst, in `docker-compose.yml` wieder `"80:80"` / `"443:443"` setzen.

### Schritt 5 – Challenge-Datei beobachten

In einem **zweiten** PowerShell-Fenster:

```powershell
cd "C:\Users\Preier.PPC\Meine Ablage\SeDat\sedat\examples\lab_ppc_at"
Get-Content .\state\acme-dns-challenge.txt -Wait -ErrorAction SilentlyContinue
```

Oder Logs:

```powershell
docker compose logs -f sedat
```

Suche nach Zeilen wie `DNS-01 challenge written` und  
`waiting for DNS propagation (set TXT records now…)`.

Die Config wartet **180 Sekunden**, nachdem alle TXT-Zeilen geschrieben sind. In dieser Zeit musst du den DNS-Eintrag setzen (Schritt 6).

Beispielinhalt der Datei (eine Zeile):

```text
_acme-challenge.sedat-lab.ppc.at. IN TXT "irgend-ein-langer-wert"
```

### Schritt 6 – TXT am eigenen DNS-Server eintragen

Am DNS, der für **ppc.at** autoritativ ist (dein Server / Panel):

1. Neuen Eintrag vom Typ **TXT** anlegen.  
2. Name / Host (je nach Oberfläche):

   - oft relativ: `_acme-challenge.sedat-lab`  
   - oder FQDN: `_acme-challenge.sedat-lab.ppc.at`  
   - **Wichtig:** Zone nicht doppelt anhängen (kein `_acme-challenge.sedat-lab.ppc.at.ppc.at`).

3. Wert: nur der Text **in den Anführungszeichen** aus der Datei (ohne die Anführungszeichen selbst, sofern die UI das so erwartet).  
4. Speichern / Zone neu laden.

### Schritt 7 – Sichtbarkeit prüfen

Von einem Rechner mit Internetzugang (oder dem PC):

```powershell
nslookup -type=TXT _acme-challenge.sedat-lab.ppc.at 8.8.8.8
```

oder:

```powershell
Resolve-DnsName _acme-challenge.sedat-lab.ppc.at -Type TXT -Server 8.8.8.8
```

Du musst denselben Wert sehen wie in der Challenge-Datei.  
Wenn noch nichts kommt: TTL/Propagation abwarten, Eintrag und Zonensuffix prüfen, erneut innerhalb des 180‑Sekunden-Fensters speichern. Bei Bedarf Stack neu starten und Fenster erneut nutzen:

```powershell
docker compose restart sedat
```

### Schritt 8 – Zertifikat abwarten

```powershell
docker compose logs --tail=100 sedat
```

Erfolg: Hinweise auf ausgestelltes Zertifikat / `certificate installed`.  
Staging-Zertifikate sind im Browser **nicht** vertrauenswürdig – das ist normal.

Lokal prüfen (Hosts-Eintrag vorausgesetzt; **Port 8443**):

```powershell
curl.exe -k -I https://sedat-lab.ppc.at:8443/hello/
curl.exe -k https://sedat-lab.ppc.at:8443/hello/
```

`-k` ignoriert die Staging-Warnung. Später mit Production-Zertifikat ohne `-k`.

### Schritt 9 – Aufräumen und Production (erst nach grünem Staging)

1. Alten Challenge-**TXT** am DNS wieder löschen (oder SeDat-Cleanup abwarten).  
2. In `config/sedat.toml` setzen: `directory = "production"`.  
3. Neu starten und Schritte 5–8 wiederholen (neuer TXT, neues Zertifikat).

```powershell
docker compose up -d --force-recreate sedat
```

---

## Teil B – „Internet-Nutzer“ / Besuchertest

### Lokal (empfohlen ohne öffentliche IP)

Ports: **8080** = HTTP-Redirect, **8443** = HTTPS.

```powershell
curl.exe -k -I http://sedat-lab.ppc.at:8080/
curl.exe -k -I https://sedat-lab.ppc.at:8443/hello/
curl.exe -k https://sedat-lab.ppc.at:8443/hello/
curl.exe -k -I https://sedat-lab.ppc.at:8443/sedat
curl.exe -k -I https://sedat-lab.ppc.at:8443/seda
curl.exe -k -I https://sedat-lab.ppc.at:8443/no-such-page
```

Im Browser: `https://sedat-lab.ppc.at:8443/hello/` (Staging-Warnung bestätigen).

| URL | Erwartung |
|-----|-----------|
| `/hello/` | 200, Text „Hello from SeDat + Seda“ |
| `/sedat`, `/seda` | 200 (Doku) |
| unbekannter Pfad | 404 |
| `http://…:8080/` | Redirect auf HTTPS |

Optional PQC-Gruppe (OpenSSL 3.5+):

```powershell
echo | openssl s_client -connect 127.0.0.1:8443 -servername sedat-lab.ppc.at -groups X25519MLKEM768:X25519 2>$null | findstr /i group
```

### Von außen

Nur sinnvoll mit erreichbarer Adresse (öffentliche IP + Port 80/443 oder Tunnel). Dann dieselben `curl`-Befehle **ohne** Hosts-Trick und mit echtem A-Record.

---

## Optional: Cloudflare statt Hand-TXT

Nur wenn du API-Automation willst:

1. In `config/sedat.toml`: `dns_provider = "cloudflare"`, `dns_propagation_wait_secs = 0`.  
2. Token mit DNS-Edit nur für Zone `ppc.at`.  
3. `.env` mit `SEDAT_CLOUDFLARE_API_TOKEN=…`, in Compose ggf. wieder `env_file` ergänzen.  
4. Details: [docs/ACME_DNS01.md](../../docs/ACME_DNS01.md) (Abschnitt Cloudflare).

Für dieses Lab bleibt **file + manueller DNS** der vorgesehene Weg.

---

## Typische Probleme

| Symptom | Was tun |
|---------|---------|
| Challenge-Datei bleibt leer | Logs prüfen; ACME enabled? `docker compose restart sedat` |
| TXT bei 8.8.8.8 unsichtbar | Falscher Name/Suffix; Zone nicht autoritativ; zu früh geprüft |
| Zertifikat kommt nicht | TXT zu spät gesetzt (>180 s); Wartezeit erhöhen; Staging-Logs lesen |
| Browser „nicht vertrauenswürdig“ | Staging – erwartet; oder Hosts zeigt woanders hin |
| Von außen Timeout | Keine öffentliche Erreichbarkeit – lokal testen (siehe oben) |
| 502 / leere Seite | `docker compose ps`; Seda-Logs; Upstream `seda:9080` |

---

## Dateien in diesem Ordner

| Pfad | Zweck |
|------|--------|
| `config/sedat.toml` | Edge: ACME file, 180 s Wartezeit, Routing |
| `config/seda.toml` | Backend + `/hello` |
| `site/hello/` | HTML im RAM von Seda |
| `state/` | ACME-Zustand + `acme-dns-challenge.txt` (Host-Mount) |
| `docker-compose.yml` | Lab-Stack |
| `scripts/*.sh` | Hilfschecks (Linux/Git-Bash) |
