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

Stand: Dezember 2026. Diese Seite fasst **was heute empfohlen und verbreitet ist**, **was Let’s Encrypt plant**, und **was SeDat konkret tun muss**.

Ausführliche Lesefassung: **[PQC_AUSFUEHRLICH.md](PQC_AUSFUEHRLICH.md)**.

## Kurzfazit

| Ebene | Stand der Technik (empfohlen) | SeDat heute | Aktion |
|-------|-------------------------------|-------------|--------|
| **TLS Key Exchange** (Schutz vor *harvest-now-decrypt-later*) | Hybrid **`X25519MLKEM768`** zuerst, Fallback `X25519` / klassische Gruppen; **TLS 1.3** | rustls + **`aws-lc-rs`** (seit v0.1.46) | **erledigt** — Selftest `tls_pq_kx` |
| **Zertifikats-Authentisierung** (Server-Identität) | Noch klassisch (ECDSA P-256 / RSA); LE plant PQ-Zerts | ACME DNS-01, klassische Leaf-Zerts | **Nichts eilig**; LE-PQ-Issuance abwarten |
| **Let’s Encrypt Algorithmen „jetzt“** | Weiterhin klassische Leaf-Zerts; PQ betrifft vor allem **Key Exchange** am Edge | Staging/Production ACME unverändert nutzbar | DNS-01 + Staging → Production wie gehabt |

**Wichtig:** Für Post-Quantum-*Verschlüsselung* der Session brauchst du **kein neues Let’s-Encrypt-Zertifikat**. Hybrid-Key-Exchange läuft mit bestehenden ECDSA/RSA-Zerts. PQ-*Zertifikate* (Authentisierung) sind ein **separates**, späteres Thema.

## Was „neueste / verbreitete“ Empfehlung bedeutet

### 1. Key Exchange (jetzt umsetzen)

- Verbreitet und empfohlen: Hybridgruppe **`X25519MLKEM768`** (X25519 + ML-KEM-768).
- Gründe:
  - Schützt vor nachträglicher Entschlüsselung aufgezeichneter TLS-Sessions.
  - Chrome, Firefox, Edge, große CDNs verhandeln das bereits in großem Maßstab.
  - OpenSSL 3.5+ und **rustls + aws-lc-rs** bieten es an; rustls priorisiert es mit aws-lc-rs.
- Fallback: klassisches `X25519` (und ggf. P-256/P-384) behalten – Clients ohne PQ verbinden weiter.
- Nur **TLS 1.3** kann PQ-Key-Exchange; TLS 1.2 bleibt klassisch (SeDat erlaubt 1.2+1.3).

### 2. Zertifikate / Let’s Encrypt (noch nicht „einschalten und fertig“)

Laut Let’s Encrypt (Roadmap Mitte 2026):

- Fokus für die Web-PKI: **Merkle Tree Certificates (MTCs)** als PQ-Authentisierungs-Pfad.
- Zielbilder (ungefähr): Staging-Umgebung spät 2026, produktionsreif eher **2027**.
- Parallel Tracking: **ML-DSA** in X.509/TLS – Ecosystem (Browser, Root-Programme, ACME-Clients) muss mitziehen.
- **Heute ändert sich an der Issuance nichts:** bestehende LE-Zerts und ACME DNS-01 bleiben gültig.

Für SeDat heißt das:

1. **Jetzt:** PQ-Key-Exchange am Proxy (Crypto-Provider).
2. **Später:** ACME-/Cert-Pipeline erweitern, sobald LE PQ-Zerts (MTC und/oder ML-DSA) und Clients bereit sind – nicht vorwegnehmen.

## SeDat Ist-Zustand (Code)

Seit **v0.1.46** ([`Cargo.toml`](../Cargo.toml), ADR-011):

- `rustls` / `hyper-rustls` / `instant-acme` / `rcgen` mit **`aws-lc-rs`**.
- `ensure_crypto_provider()` installiert `aws_lc_rs::default_provider()` (Hybrid-KEX inkl. Fallbacks).
- Selftest-Check **`tls_pq_kx`**; Unit-Test `aws_lc_rs_offers_hybrid_pq_kx`.
- Build braucht **cmake** (Dockerfile + CI).

### Verify (OpenSSL 3.5+)

```bash
openssl s_client -connect example.com:443 -servername example.com \
  -groups X25519MLKEM768:X25519 </dev/null 2>/dev/null | grep -i group
# Erwartung: Negotiated TLS1.3 group: X25519MLKEM768
```

## Was noch offen ist

### Phase A – PQ Key Exchange

**Erledigt** in v0.1.46.

### Phase B – Let’s Encrypt PQ-Zertifikate (später, beobachten)

1. LE Staging/Production auf MTC / ML-DSA beobachten (IETF PLANTS, ACME-Erweiterungen).
2. `instant-acme` und SeDat-Order/Finalize anpassen, wenn Profile/Extensions feststehen.
3. Dual-Stack-Übergang planen (klassisches Leaf + PQ-Auth), bis Browser flächendeckend PQ-Auth unterstützen.
4. **Nicht** jetzt eigene experimentelle PQ-Leafs in Produktion erzwingen.

### Phase C – Ops / Messung

1. Optional Metrik/Log: ausgehandelte KEX-Gruppe (wenn rustls/API das hergibt) für Dashboards.
2. Load-Test: PQ-Handshake ist etwas teurer – `limits` / cgroup-Sizing prüfen.

## Was bewusst *nicht* empfohlen wird

- Warten auf LE-PQ-Zerts, **ohne** Key Exchange umzustellen → HNDL-Risiko bleibt.
- Nur ML-KEM ohne Hybrid, ohne Fallback → Kompatibilitätsbruch.
- OCSP stapling als „PQ-Maßnahme“ → irrelevant; LE hat OCSP ohnehin zurückgefahren.
- Eigenbau von PQ-Zertifikaten außerhalb der CA-/Browser-Programme.

## Bezug zu DNS-01 / Wildcards

PQC am Key Exchange und ACME DNS-01 sind **orthogonal**:

- DNS-01 liefert weiterhin klassische (oder später PQ-) Leaf-Zerts.
- Wildcard + Apex bleiben DNS-01-Pflicht (siehe [ACME_DNS01.md](ACME_DNS01.md)).

## Checkliste für Maintainer

- [ ] Dependency-Audit: alle rustls-Nutzer auf denselben Provider
- [ ] Feature-Flag-Strategie (`default = aws-lc-rs`, optional `ring` nur Dev?) dokumentieren
- [ ] CI: Build + Handshake-Test mit PQ-Gruppe
- [ ] SECURITY.md / DECISIONS.md ADR
- [ ] Nach LE-Ankündigung: Ticket für ACME-PQ-Issuance (Phase B)

## Referenzen

- Let’s Encrypt: [A Post-Quantum Future for Let's Encrypt](https://letsencrypt.org/2026/06/03/pq-certs)
- rustls Defaults / `X25519MLKEM768` (aws-lc-rs)
- Mozilla / TLS-Konfiguratoren: Hybridgruppe in Intermediate-Profilen (OpenSSL 3.5+)

Verwandt: [SECURITY.md](SECURITY.md) · [ACME_DNS01.md](ACME_DNS01.md) · [CONFIG.md](CONFIG.md) · [IDEAS.md](IDEAS.md).
