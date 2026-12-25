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
# SeDat — Stand und offene Punkte

Version **0.3.5** (keine IP-Sperre mehr, wenn ein Browser eine Verbindung für eine andere eigene Seite wiederverwendet, siehe [CHANGELOG](../CHANGELOG.md)). See [TLS migration](../CHANGELOG.md#034) before upgrading. Pfadrouten können den Prefix behalten (`strip_prefix = false`) und den ausgehenden PROXY-Header je Route überschreiben (`proxy_protocol_outbound`). Alle Kernphasen (**P0–P18**), Proxy-Erweiterungen,
OS-Hardening-Korrekturen und die vollständige Betriebs-/Fehlerdokumentation
sind umgesetzt. Diese Seite dokumentiert die aktuelle Lücke zwischen Code und
formaler Freigabe. Historische Roadmaps bleiben als Verlauf; widerspricht eine
ältere Datei dieser Seite, gilt diese Seite.

**SemVer (ADR-012):** Bis die ACME-/Trust-Freigabe geschlossen ist, kommen
Betriebsfixes und Doku als Patch (`0.3.x`), kompatible Features als Minor,
bewusste Brüche als Major.

## Was läuft

Edge-Reverse-Proxy: immer aktives TLS 1.2/1.3 (`rustls` + `aws-lc-rs`,
Bootstrap-Zertifikat `sedat.ppc.at` als Erststart-Fallback), optional
erzwungener hybrider Schlüsselaustausch `X25519MLKEM768`, ACME DNS-01 (`file`,
Cloudflare, Webhook) mit RFC 9773 ARI, HTTP/1.1 und HTTP/2, HTTP/3 mit Feature
`http3` und `experimental.h3`. Virtual-Host-/Prefix-Routing, Upstream-Pools,
aktives/passives Health-Checking, idempotenter Retry, optionales Upstream-mTLS
und IP-Pinning, PROXY Protocol v2 (Outbound + Allowlist-geschütztes Inbound),
Limits, IP-Bans inklusive HMAC-Ban-Share, Browser-Sicherheitsheader, gehärteter
Admin-Socket (`selftest`, `ready`, `reload`, `bans`), JSONL-Audit, Prometheus
(Admin oder Loopback-Sidecar mit DNS-Rebinding-Schutz), Privilege-Drop sowie
Landlock/Seccomp-BPF vor Start der Worker-Threads.

Primärplattform ist **Linux**. Windows-Entwicklung über **WSL2** oder **Docker**.

## Offen

| Thema | Stand |
|-------|--------|
| ACME-/TLS-Freigabe | `docs/ACME_TRUST_PROFILES.md`: Entwicklungskandidat, nicht release-qualifiziert. Der automatische Pebble-Container ist nicht mehr Teil der Hosted-CI, sondern das explizite Lab-Gate `scripts/ci_pebble_issue.sh`. Falsche CA, Hostname, Signatur, Ablauf, Sperrung, leere Bundles, Rotation auf QUIC und TCP sowie Rollback sind nicht als formales Freigabeprotokoll belegt. `cargo test` ersetzt das nicht. |
| Post-Quantum-Authentisierung | Nur Key Exchange. `tls.require_pq_kex` erzwingt `X25519MLKEM768` und TLS 1.3. Keine ML-DSA-, SLH-DSA- oder MTC-Zertifikate, keine PQ-ACME-Accounts, keine PQ-CSRs. Wartet auf Let’s Encrypt (Zielbild grob 2027). Siehe [PQC.md](PQC.md) Phase B. |
| PQ-Betrieb | Keine Metrik der ausgehandelten KEX-Gruppe. Kein Lasttest für den teureren PQ-Handshake ([PQC.md](PQC.md) Phase C). |
| Let’s Encrypt live | Staging/Production mit **file**/TXT in die eigene Zone (Hauptweg) bzw. optional Cloudflare ist betrieblich noch nicht als Freigabelauf abgeschlossen. Siehe [ACME_DNS01.md](ACME_DNS01.md) und [DEPLOY_KMBHELP.md](DEPLOY_KMBHELP.md). |
| Seda | Abnahme und Compose nutzen Mock-Seda (`deploy/mock-seda/`). Ein veröffentlichtes Seda-Binary ist nicht Teil dieses Repos. |
| SBOM | `cargo cyclonedx` ist zurückgestellt. |

## Absichtlich nicht enthalten

- Prozess-Neustart bleibt nötig für Listen-Adressen (`server.listen`, `listen_tls`, `http_redirect_listen`), `server.metrics_listen`, Landlock/Seccomp, `experimental.h3`, `tls.require_pq_kex` sowie das Einschalten von ACME aus dem Kaltstart.
- Config-Signatur (E9) ist abgelehnt.
- Zähler über Hosts hinweg: HMAC-Ban-Datei plus Prometheus, kein eigener Replikationsdienst.
- Kein Windows-Dienst, kein Pingora, kein OCSP als Pflicht, kein öffentliches `/health` oder `/metrics`.
- Kein WebSocket nach TLS-Terminierung und keine Kompression. WebSocket bleibt nur erhalten, wenn der Name in `[[passthrough]]` roh durchgereicht wird. Das JSONL-Audit schreibt Sicherheitsereignisse, kein Access-Log jedes Requests.

## Ban-Share

Bans wirken pro Prozess und optional über mehrere Instanzen hinweg über eine
gemeinsame, per `flock` serialisierte und HMAC-signierte Ban-Datei
([MULTI_INSTANCE.md](MULTI_INSTANCE.md)). Instanzen ohne diese Datei bleiben
getrennt. Hinter einem Load-Balancer ohne Ban-Share bleiben Sperren am Balancer
die richtige Stelle.
