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

## Post-Quantum Cryptography (PQC)

Stand: Dezember 2026. Diese Seite fasst zusammen, **was heute empfohlen und
verbreitet ist**, **was Let’s Encrypt plant** und **wie SeDat damit umgeht**.

Ausführliche Lesefassung: **[PQC_AUSFUEHRLICH.md](PQC_AUSFUEHRLICH.md)**.

## Kurzfazit

| Ebene | Stand der Technik (empfohlen) | SeDat heute | Status |
|-------|-------------------------------|-------------|--------|
| **TLS Key Exchange** (Schutz vor *harvest-now-decrypt-later*) | Hybrid **`X25519MLKEM768`** zuerst, Fallback `X25519` / klassische Gruppen; **TLS 1.3** | rustls + **`aws-lc-rs`** (optional strikt erzwingbar via `tls.require_pq_kex = true`) | **umgesetzt** — Selftest `tls_pq_kx` |
| **Zertifikats-Authentisierung** (Server-Identität) | Noch klassisch (ECDSA P-256 / RSA); LE plant PQ-Zerts | ACME DNS-01, klassische Leaf-Zerts | **Beobachten**; LE-PQ-Issuance (~2027) abwarten |
| **Let’s Encrypt Algorithmen „jetzt“** | Weiterhin klassische Leaf-Zerts; PQ betrifft vor allem **Key Exchange** am Edge | Staging/Production ACME unverändert nutzbar | DNS-01 + Staging → Production wie gehabt |

**Wichtig:** Für Post-Quantum-*Verschlüsselung* der Session brauchst du **kein
neues Let’s-Encrypt-Zertifikat**. Hybrid-Key-Exchange läuft mit bestehenden
ECDSA/RSA-Zertifikaten. PQ-*Zertifikate* (Authentisierung) sind ein
**separates**, späteres Thema.

## Was „Stand der Technik“ bedeutet

### 1. Key Exchange (bereits aktiv)

- Verbreitet und empfohlen: Hybridgruppe **`X25519MLKEM768`** (X25519 + ML-KEM-768).
- Gründe:
  - Schützt vor nachträglicher Entschlüsselung aufgezeichneter TLS-Sessions (*harvest-now-decrypt-later*).
  - Chrome, Firefox, Edge und große CDNs verhandeln es breit.
  - **rustls + aws-lc-rs** priorisiert es standardmäßig.
- Fallback: standardmäßig (`tls.require_pq_kex = false`) bleibt klassisches `X25519` / TLS 1.2 für ältere Clients erreichbar. Mit `tls.require_pq_kex = true` erzwingt SeDat ausschließlich TLS 1.3 + `X25519MLKEM768` (Änderung erfordert Prozess-Neustart).

### 2. Zertifikate / Let’s Encrypt (Phase B)

Laut Let’s Encrypt (Roadmap Mitte 2026):
- Fokus für die Web-PKI: **Merkle Tree Certificates (MTCs)** als PQ-Authentisierungs-Pfad (Staging spät 2026, produktionsreif eher **2027**).
- Parallel: **ML-DSA** in X.509/TLS.
- **Heute ändert sich an der Issuance nichts:** bestehende LE-Zertifikate und ACME DNS-01 bleiben gültig.

## SeDat Ist-Zustand (Code)

- Alle TLS/QUIC-Crates (`rustls`, `hyper-rustls`, `instant-acme`, `rcgen`, `quinn`) nutzen denselben Crypto-Provider **`aws-lc-rs`** (ADR-011).
- Selftest-Check **`tls_pq_kx`** prüft die Hybrid-Fähigkeit und meldet `required=Some(true|false)`.
- Build benötigt **cmake** (`deploy/Dockerfile`, CI, [INSTALL.md](INSTALL.md)).

### Verify (OpenSSL 3.5+)

```bash
openssl s_client -connect example.com:443 -servername example.com \
  -groups X25519MLKEM768:X25519 </dev/null 2>/dev/null | grep -i group
# Erwartung: Negotiated TLS1.3 group: X25519MLKEM768
```

## Offene Punkte

- **Phase B – Let’s Encrypt PQ-Zertifikate (später):** MTC / ML-DSA beobachten und `instant-acme` / Order-Pipeline nachziehen, sobald Profile und Browser-Support stabil sind.
- **Phase C – Ops / Messung:** Metrik für die tatsächlich ausgehandelte KEX-Gruppe sowie Lasttest für den höheren CPU-Bedarf von PQ-Handshakes.

## Was bewusst *nicht* empfohlen wird

- Warten auf LE-PQ-Zerts, **ohne** Key Exchange umzustellen → HNDL-Risiko bleibt.
- Nur ML-KEM ohne Hybrid und ohne bewusste Client-Kompatibilitätsprüfung.
- OCSP-Stapling als „PQ-Maßnahme“ → irrelevant; LE hat OCSP zurückgefahren.
- Eigenbau experimenteller PQ-Zertifikate außerhalb der CA-/Browser-Programme.

## Checkliste für Maintainer

- [x] Dependency-Audit: alle rustls-Nutzer (inkl. `quinn`) auf demselben Provider (`aws-lc-rs`)
- [x] CI: Build + Unit-Tests mit Hybrid-PQ-Gruppe (`aws_lc_rs_offers_hybrid_pq_kx`, `required_pq_kex_filters_classical_groups_and_tls12_suites`)
- [x] `SECURITY.md` / `DECISIONS.md` ADR (ADR-011)
- [ ] Phase C: Metrik der ausgehandelten KEX-Gruppe + PQ-Lasttest
- [ ] Nach LE-Ankündigung: Ticket für ACME-PQ-Issuance (Phase B)

## Referenzen

- Let’s Encrypt: [A Post-Quantum Future for Let's Encrypt](https://letsencrypt.org/2026/06/03/pq-certs)
- Verwandt: [SECURITY.md](SECURITY.md) · [ACME_DNS01.md](ACME_DNS01.md) · [CONFIG.md](CONFIG.md) · [STATUS.md](STATUS.md) · [TROUBLESHOOTING.md](TROUBLESHOOTING.md)
