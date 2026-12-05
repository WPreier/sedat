# Lab: `sedat-lab.ppc.at` (SeDat + Seda + Hello)

Vollständige lokale Testumgebung auf dem Entwicklungs-PC (Docker).  
Du bist **A) Admin** (Einrichtung) und **B) Internet-Nutzer** (End-to-End-Test).

## Was läuft

```text
Internet → :80/:443 → SeDat (TLS, ACME DNS-01 Staging, PROXY v2)
                   → Seda :9080 (Hello unter /hello/ aus RAM)
```

| Dienst | Rolle |
|--------|--------|
| **sedat** | Edge, Zertifikat, Routing |
| **seda** | Statische Hello-Site aus Memory |
| Site | `examples/lab_ppc_at/site/hello/` → URL `https://sedat-lab.ppc.at/hello/` |

Seda-Quellcode: `vendor/seda` (Clone von https://github.com/WPreier/seda).

---

## A) Admin – was du wo eintragen musst

### 1. DNS (Zone `ppc.at`)

Am DNS-Provider der Zone **ppc.at** (idealerweise Cloudflare, weil SeDat DNS-01 per API nutzt):

| Typ | Name / Host | Wert | Bemerkung |
|-----|-------------|------|-----------|
| **A** | `sedat-lab` | **öffentliche IPv4** dieses PCs | Pflicht für LE + externe Tests |
| **AAAA** | `sedat-lab` | öffentliche IPv6 (falls vorhanden) | sonst weglassen |
| Proxy | aus / „DNS only“ | — | Bei Cloudflare: **grau** (nicht orange), sonst terminiert CF TLS statt SeDat |

Ergebnis: `sedat-lab.ppc.at` → deine öffentliche IP.

Optional später Wildcard-Test:

| Typ | Name | Wert |
|-----|------|------|
| A | `*.sedat-lab` | dieselbe IPv4 |

Dann in `config/sedat.toml` `domains = ["sedat-lab.ppc.at", "*.sedat-lab.ppc.at"]` setzen und neu starten.

### 2. Port-Weiterleitung / Firewall

Auf dem Router bzw. der Windows-Firewall:

- **TCP 80** → dieser PC (HTTP→HTTPS Redirect + manche Checks)
- **TCP 443** → dieser PC (HTTPS)

Docker published `80:80` und `443:443`.

### 3. Cloudflare API-Token

1. Cloudflare → My Profile → API Tokens → Create Token  
2. Rechte: **Zone → DNS → Edit**, **Zone → Zone → Read**  
3. Zone Resources: nur **ppc.at**  
4. Token kopieren:

```powershell
cd "examples\lab_ppc_at"
copy .env.example .env
# .env editieren:
# SEDAT_CLOUDFLARE_API_TOKEN=...dein Token...
```

### 4. Stack starten

```powershell
cd "examples\lab_ppc_at"
# Seda-Clone falls fehlend:
if (-not (Test-Path vendor\seda\.git)) {
  git clone --depth 1 https://github.com/WPreier/seda.git vendor\seda
}
docker compose up --build -d
docker compose logs -f sedat
```

Warten bis ACME Staging ein Zertifikat hat (Logs: order / certificate). Staging-Zerts sind im Browser **nicht** trusted – erwartet.

Nach erfolgreichem Staging: in `config/sedat.toml` `directory = "production"`, dann:

```powershell
docker compose up -d --force-recreate sedat
```

### 5. Admin-Checks

```powershell
docker compose ps
docker compose logs --tail=100 sedat
# TLS am Host (nach DNS-Propagierung):
openssl s_client -connect sedat-lab.ppc.at:443 -servername sedat-lab.ppc.at </dev/null
```

Unter Linux/Git-Bash auch: `bash scripts/admin_check.sh`.

---

## B) Internet-Nutzer – Durchtest

Von einem anderen Netz (oder nach DNS-Propagierung vom gleichen PC):

```bash
# DNS
dig +short A sedat-lab.ppc.at

# Redirect
curl -I http://sedat-lab.ppc.at/

# Seite
curl -I https://sedat-lab.ppc.at/hello/
curl https://sedat-lab.ppc.at/hello/

# Docs / 404
curl -I https://sedat-lab.ppc.at/sedat
curl -I https://sedat-lab.ppc.at/seda
curl -I https://sedat-lab.ppc.at/no-such-page

# PQC-KEX (OpenSSL 3.5+)
openssl s_client -connect sedat-lab.ppc.at:443 -servername sedat-lab.ppc.at \
  -groups X25519MLKEM768:X25519 </dev/null 2>/dev/null | grep -i group
```

Oder: `bash scripts/user_check.sh`.

Erwartung:

| URL | Status |
|-----|--------|
| `/hello/` | 200, HTML „Hello from SeDat + Seda“ |
| `/sedat`, `/seda` | 200 (embedded docs) |
| unbekannter Pfad | 404 |
| HTTP `/` | Redirect → HTTPS |

---

## Hinweise

- **ACME startet mit Staging** – Browser-Warnung normal. Production erst nach grünem Staging.
- **Self-Signed kurz nach Start:** bis DNS-01 fertig ist, kann SeDat ein Self-Signed zeigen.
- Token nie committen (`.env` ist gitignored).
- Lab läuft als root in Containern nur für Bind :80/:443; Produktions-Unit nutzt Privilege Drop.
- PQC: Hybrid-KEX seit SeDat v0.1.46 (`aws-lc-rs`); Leaf bleibt klassisch (LE).
