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

## Post-Quanten-Kryptografie in SeDat

**Stand 5. Dezember 2026.** Lesefassung von [PQC.md](PQC.md). Der beschriebene Wechsel des TLS-Providers ist ein Vorschlag für SeDat. Der Quellstand und die öffentlichen Referenzen wurden abgeglichen. Die Handshake-Befehle unten sind Prüfanleitungen für einen entsprechend gebauten Testserver.

## Was bedeutet das für SeDat?

SeDat kann den **Schlüsselaustausch für TLS 1.3** auf die Hybridgruppe **`X25519MLKEM768`** erweitern und dabei vorhandene RSA- oder ECDSA-Zertifikate weiterverwenden. Der praktische Nutzen ist, aufgezeichneten HTTPS-Verkehr besser gegen spätere Entschlüsselung durch Quantencomputer abzusichern. Dafür muss die Hybridgruppe bei der jeweiligen Verbindung tatsächlich ausgehandelt werden.

Seit **v0.1.46** verwendet SeDat den rustls-Provider **`aws-lc-rs`** und bietet hybriden Schlüsselaustausch (`X25519MLKEM768`) an. Selftest-Check `tls_pq_kx` bestätigt das. Die Umstellung auf postquantenfähige **Server-Authentisierung** kommt separat, sobald Zertifizierungsstelle, ACME-Client und Clients die geeigneten Verfahren unterstützen. [SeDat-TLS-Initialisierung](../src/tls/mod.rs) · [rustls – Schlüsselaustauschgruppen](https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/static.DEFAULT_KX_GROUPS.html)

## Drei Aufgaben einer HTTPS-Verbindung

| Aufgabe | Was passiert? | Was ändert sich durch PQC? |
| --- | --- | --- |
| **Schlüsselaustausch** | Browser und Server vereinbaren beim TLS-Handshake gemeinsame Geheimnisse. Daraus leitet TLS die Schlüssel für die Verbindung ab. | Unter TLS 1.3 kombiniert `X25519MLKEM768` den klassischen Schlüsselaustausch X25519 mit ML-KEM-768. |
| **Server-Authentisierung** | Der Browser prüft anhand von Zertifikatskette, Hostname und Signatur, mit welchem Server er spricht. | SeDat kann beim hybriden Schlüsselaustausch weiterhin klassische ECDSA- oder RSA-Zertifikate verwenden. Postquantenfähige Signaturen und Zertifikate erfordern eigene Unterstützung. |
| **Domainvalidierung für die Ausstellung** | Bei ACME DNS-01 weist der Betreiber die Kontrolle über einen Namen mit einem DNS-TXT-Eintrag nach. | Der gewählte TLS-Schlüsselaustausch ändert den DNS-01-Ablauf nicht. Let's Encrypt verlangt DNS-01 für Wildcard-Namen. |

**Ein Beispiel.** Ein Browser handelt mit SeDat TLS 1.3 und `X25519MLKEM768` aus. SeDat weist seine Identität mit dem vorhandenen ECDSA-Zertifikat nach. Die Verbindung hat damit einen hybriden Schlüsselaustausch und eine klassische Authentisierung. Ein anderer Browser kann im selben Setup `X25519` aushandeln, wenn er nur klassische Gruppen anbietet. [NIST – ML-KEM in FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [OpenSSL – TLS-Gruppen](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/) · [Let’s Encrypt – Challenge-Typen](https://letsencrypt.org/docs/challenge-types/)

### Welches Risiko soll die Hybridgruppe mindern?

Ein Angreifer kann verschlüsselten Verkehr heute mitschneiden und für einen späteren Entschlüsselungsversuch speichern. Dafür steht **HNDL**, kurz für *harvest now, decrypt later*. Die Hybridgruppe kombiniert zwei Verfahren, um die bei der Sitzung verwendeten Geheimnisse widerstandsfähiger zu machen. Das ist besonders relevant für Daten, die lange vertraulich bleiben sollen. Die beschriebene Hybridgruppe gehört zu TLS 1.3. Verbindungen, die weiterhin TLS 1.2 oder eine rein klassische Gruppe verwenden, erhalten diesen Schutz durch die Umstellung nicht. [Let’s Encrypt – Hintergrund zu HNDL und Server-Authentisierung](https://letsencrypt.org/2026/06/03/pq-certs) · [OpenSSL – TLS-Gruppen](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/)

## Was der SeDat-Code heute macht

- In [Cargo.toml](../Cargo.toml) ist für rustls ausdrücklich das Feature `ring` angegeben. In [src/tls/mod.rs](../src/tls/mod.rs) installiert SeDat im regulären Startpfad den `ring`-Provider, wenn noch kein Standardprovider gesetzt ist.
- Für `instant-acme` und `hyper-rustls` ist `ring` ebenfalls als Feature angegeben. Abhängigkeiten können zusätzlich weitere Features aktivieren. Ob `aws-lc-rs` im Build auftaucht, sagt allein noch nichts über den Provider oder die ausgehandelte Gruppe am SeDat-Listener aus.
- Mit dem regulär verwendeten `ring`-Provider handelt SeDat am TLS-Listener keine Gruppe `X25519MLKEM768` aus. Bietet der Client auch eine kompatible klassische Gruppe an, kann TLS mit dieser Gruppe funktionieren.
- HTTP/3 nutzt über Quinn einen eigenen QUIC-Verbindungspfad. Wenn HTTP/3 aktiviert ist, muss der Pfad zusätzlich geprüft werden. Dass der Hybridtest auf TCP erfolgreich ist, reicht dafür allein nicht aus.

## Umsetzung in SeDat

### 1. Den TLS-Provider umstellen

1. **Abhängigkeiten prüfen.** Ermittle, welche rustls-Features die einzelnen Abhängigkeiten aktivieren. Prüfe dabei insbesondere den HTTPS-Listener, ausgehende TLS-Verbindungen, den ACME-Client und gegebenenfalls Quinn. Der folgende Aufruf wird im SeDat-Projektordner ausgeführt.

   ~~~bash
   cargo tree -e features -i rustls
   ~~~

2. **Den Provider bewusst auswählen.** Verwende für den vorgesehenen SeDat-TLS-Pfad den rustls-Provider von `aws-lc-rs`. Prüfe, wie `tokio-rustls`, `hyper-rustls`, `instant-acme` und gegebenenfalls Quinn ihren Provider beziehen. Bei rustls 0.23 kann das Projekt den Prozessstandard explizit installieren oder den Provider beim Erstellen der TLS-Konfiguration übergeben. Prüfe den tatsächlichen Startpfad, wenn mehrere Provider im Build aktiviert sind.
3. **Hybrid bevorzugen und klassische Gruppen beibehalten.** Ziel ist `X25519MLKEM768` für geeignete TLS-1.3-Clients und weiterhin eine Verbindung mit `X25519` für klassische Clients. Prüfe die Reihenfolge der Gruppen im tatsächlich gewählten Provider. Bei rustls ist `prefer-post-quantum` für die Standardpriorisierung relevant. Bei einer eigenen Feature-Auswahl gehört die Priorität in die Prüfung.
4. **Builds auf Zielplattformen absichern.** Prüfe zuerst die unterstützten Linux-Ziele, etwa x86_64 und aarch64, in der CI. Falls einzelne Zielplattformen einen klassischen `ring`-Build benötigen, dokumentiere die Build-Option und die dort verfügbaren Gruppen. [rustls – Cargo-Features](https://docs.rs/crate/rustls/latest/features) · [rustls – CryptoProvider](https://docs.rs/rustls/latest/rustls/crypto/struct.CryptoProvider.html)

### 2. Den Handshake am richtigen Endpunkt testen

Verwende einen Testclient mit OpenSSL 3.5 oder neuer und prüfe den SeDat-Ursprung. Wenn ein CDN oder Proxy TLS bereits vor SeDat terminiert, zeigt ein Test der öffentlichen Adresse zunächst dessen TLS-Gruppe. Die folgenden Platzhalter stehen für die erreichbare Adresse des SeDat-Listeners und den zugehörigen Zertifikatsnamen. SNI übermittelt diesen Namen auch dann, wenn du dich direkt zur IP-Adresse verbindest. [OpenSSL – s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/)

~~~bash
openssl version
endpoint=192.0.2.10:443
hostname=example.com

# Nur die Hybridgruppe zulassen. Ein erfolgreicher TLS-1.3-Handshake weist sie nach.
openssl s_client -connect "$endpoint" -servername "$hostname" \
  -tls1_3 -groups X25519MLKEM768 -brief </dev/null

# Dem Client beide Gruppen anbieten. Nach der Umstellung sollte Hybrid gewählt werden.
openssl s_client -connect "$endpoint" -servername "$hostname" \
  -tls1_3 -groups X25519MLKEM768:X25519 -brief </dev/null

# Klassischen Fallback gezielt prüfen.
openssl s_client -connect "$endpoint" -servername "$hostname" \
  -tls1_3 -groups X25519 -brief </dev/null
~~~

| Prüfung | Erwartung nach der Umstellung |
| --- | --- |
| Nur `X25519MLKEM768` | TLS 1.3 kommt mit der Hybridgruppe zustande. |
| Beide Gruppen | Die Ausgabe weist `X25519MLKEM768` aus. Ein erfolgreicher Handshake allein genügt bei diesem Aufruf nicht als Nachweis. |
| Nur `X25519` | TLS 1.3 funktioniert mit der klassischen Gruppe. |
| Zertifikatsprüfung | Der erwartete Hostname und die Zertifikatskette werden akzeptiert. Prüfe dies zusätzlich mit `-verify_hostname "$hostname" -verify_return_error`. Für ein Staging-Zertifikat muss der Testclient die passende Staging-CA für diesen Test kennen. |

Bei einer Fehlermeldung zu einer unbekannten Gruppe prüfe zuerst die OpenSSL-Version und ihre verfügbaren Gruppen. Wenn der klassische Test funktioniert und der reine Hybridtest scheitert, prüfe, ob du SeDat direkt erreichst und welcher Provider und welche Gruppen im laufenden Build aktiv sind. Prüfe HTTP/3 separat mit einem QUIC-fähigen Client, wenn es zum Betriebsumfang gehört. [OpenSSL – Gruppen und Auswahl](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/) · [Let’s Encrypt – Staging-Vertrauensketten](https://letsencrypt.org/docs/staging-environment/)

### 3. Betrieb und Kompatibilität überprüfen

- Wiederhole die Handshake-Tests in der CI. Prüfe für unterstützte klassische Clients den Fallback und bei Bedarf TLS 1.2 entsprechend der bestehenden TLS-Policy.
- Miss Handshake-Zeit, CPU und Speicher bei vielen neuen Verbindungen. Halte die Ergebnisse neben den vorhandenen Limits und cgroup-Vorgaben fest. Wenn die eingesetzte API die ausgehandelte Gruppe bereitstellt, kann ein Log oder eine Metrik die Verteilung von Hybrid- und klassischen Verbindungen zeigen.
- Dokumentiere die TLS-Policy in [SECURITY.md](SECURITY.md) und die Entscheidung im Projekt. Beschreibe im [Bedrohungsmodell](THREAT_MODEL.md), welche Verbindungen den hybriden Schutz erhalten. OCSP-Stapling betrifft den Zertifikatsstatus und ersetzt diese Prüfung des Schlüsselaustauschs nicht.

## Let’s Encrypt und postquantenfähige Serverzertifikate

Let’s Encrypt arbeitet an **Merkle Tree Certificates (MTCs)** für die öffentliche Web-PKI und nennt **ML-DSA** als Signaturalgorithmus für diesen Pfad. Im Juni 2026 nannte die CA spätes 2026 als Ziel für eine Staging-Umgebung und 2027 für Produktionsreife. Am **3. Dezember 2026** nannte sie **Anfang Februar 2027** als Ziel für die allgemeine Verfügbarkeit von MTCs. Der Termin hängt laut Let’s Encrypt unter anderem von der Abstimmung mit Browsern und Root-Programmen ab. Die Ankündigung bestätigt eine Zielplanung. Daraus lässt sich keine Freigabe für SeDat oder für einen bestimmten Client ableiten. [Let’s Encrypt – Ankündigung vom Juni](https://letsencrypt.org/2026/06/03/pq-certs) · [Let’s Encrypt – Aktualisierung vom Dezember](https://letsencrypt.org/2026/12/03/crypto-algorithms)

Für SeDat bleibt die bestehende Ausstellung klassischer RSA- oder ECDSA-Zertifikate nutzbar. Sobald ein geeignetes PQ-Profil verfügbar ist, prüfe mit `instant-acme` den vollständigen Ablauf vom Profil und Auftrag bis zur Ausstellung, Installation und Erneuerung. Die Dezember-Ankündigung nennt unter anderem Profilunterstützung, ML-DSA und den Abruf von *landmark relative certificates* als Aufgaben für ACME-Clients. Kläre vor einer Einführung auch, welche Browser und sonstigen Clients die neue Kette akzeptieren und wie klassische Clients während des Übergangs weiter unterstützt werden. [Let’s Encrypt – Anforderungen an ACME-Clients](https://letsencrypt.org/2026/12/03/crypto-algorithms)

Für Wildcard-Zertifikate bleibt die Domainvalidierung per DNS-01 erforderlich. Der Apex, beispielsweise `example.com`, muss ausdrücklich in die Namensliste, wenn dasselbe Zertifikat auch ihn abdecken soll. Die Hybridgruppe wird erst später im TLS-Handshake ausgehandelt. [Ausführliche SeDat-Anleitung zu ACME DNS-01](ACME_DNS01_AUSFUEHRLICH.md) · [Let’s Encrypt – Challenge-Typen](https://letsencrypt.org/docs/challenge-types/)

## Checkliste für Maintainer

- [ ] Rustls-Features und wirksamen Provider für jeden relevanten TLS-Pfad geprüft.
- [ ] Hybridgruppe und klassischer Fallback am SeDat-Ursprung jeweils bestätigt.
- [ ] CI für die eingesetzten Plattformen und gegebenenfalls HTTP/3 ergänzt.
- [ ] TLS-Policy, Bedrohungsmodell und betriebliche Messwerte dokumentiert.
- [ ] ACME-Unterstützung für PQ-Zertifikate als eigenes Vorhaben erfasst, sobald Profile und Client-Unterstützung konkret sind.

Verwandte Projektdokumente · [Konfiguration](CONFIG.md) · [Sicherheit](SECURITY.md) · [Bedrohungsmodell](THREAT_MODEL.md) · [Ideen](IDEAS.md)
