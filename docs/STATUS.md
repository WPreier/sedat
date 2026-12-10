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

Stand **0.2.19**. Phasen **P0–P17** und die nachgezogenen Proxy-Punkte bis
v0.2.11 sind implementiert. Diese Seite ist die aktuelle Lücke zwischen
Code und Freigabe. Historische Roadmaps bleiben als Verlauf; widerspricht
eine ältere Datei dieser Seite, gilt diese Seite.

## Was läuft

Edge-Reverse-Proxy: TLS 1.2/1.3 (rustls + aws-lc-rs), optional erzwungener
hybrider Schlüsselaustausch `X25519MLKEM768`, ACME DNS-01 (file, Cloudflare,
Webhook) mit ARI, HTTP/1.1 und HTTP/2, HTTP/3 nur mit Feature `http3` und
`experimental.h3`. Routing, Upstream-Pools, Health, idempotenter Retry,
PROXY v2, Limits, IP-Bans inklusive Ban-Share, Security-Header, Admin-Socket,
JSONL-Audit, Prometheus (Admin oder Loopback), Landlock/seccomp, Privilege-Drop.

Primärplattform Linux. Windows nur über WSL2 oder Docker.

## Offen

| Thema | Stand |
|-------|--------|
| ACME-/TLS-Freigabe | `docs/ACME_TRUST_PROFILES.md`: Entwicklungskandidat, nicht release-qualifiziert. Der Pebble-Lauf ist kein Hosted-CI-Job mehr, sondern das manuelle Lab-Gate `scripts/ci_pebble_issue.sh`. Falsche CA, Hostname, Signatur, Ablauf, Sperrung, leere Bundles, Rotation auf QUIC und TCP sowie Rollback sind nicht als Freigabeprotokoll belegt. `cargo test` ersetzt das nicht. |
| Post-Quantum-Authentisierung | Nur Key Exchange. `tls.require_pq_kex` erzwingt `X25519MLKEM768` und TLS 1.3. Keine ML-DSA-, SLH-DSA- oder MTC-Zertifikate, keine PQ-ACME-Accounts, keine PQ-CSRs. Wartet auf Let’s Encrypt (Zielbild grob 2027). Siehe `docs/PQC.md` Phase B. |
| PQ-Betrieb | Keine Metrik der ausgehandelten Gruppe. Kein Lasttest für den teureren PQ-Handshake (`docs/PQC.md` Phase C). |
| Let’s Encrypt live | Staging mit echter Cloudflare-Zone und Zonen-Token ist nicht gelaufen. Siehe `docs/ACME_DNS01_AUSFUEHRLICH.md` Abschnitt 8. |
| Seda | Abnahme und Compose nutzen Mock-Seda. Ein veröffentlichtes Seda-Binary ist nicht Teil dieses Repos. |
| SBOM | `cargo cyclonedx` ist zurückgestellt (Phase-8-Checkliste). |

## Absichtlich nicht enthalten

- Neustart bleibt nötig für Listen-Adressen, Landlock/seccomp, `metrics_listen` und das Einschalten von ACME, wenn der Renewal-Loop beim Start nicht lief.
- Config-Signatur (E9) ist abgelehnt.
- Zähler über Hosts hinweg: Ban-Datei plus Prometheus, kein eigener Replikationsdienst.
- Kein Windows-Dienst, kein Pingora, kein OCSP als Pflicht, kein öffentliches `/health` oder `/metrics`.
- Kein WebSocket-Upgrade, keine Kompression, kein Access-Log jedes Requests. Das Audit schreibt Sicherheitsereignisse.

## Ban-Share

Bans sind nicht mehr nur pro Prozess. Instanzen, die dieselbe HMAC-Ban-Datei
teilen, sehen dieselben Sperren. Instanzen ohne diese Datei bleiben getrennt.
Hinter einem Load-Balancer ohne Ban-Share bleiben Sperren am Balancer die
richtige Stelle.
