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

## SeDat mit Let’s Encrypt und DNS-01

Diese Anleitung führt von der Auswahl der Hostnamen über die erste Testausstellung bis zum HTTPS-Betrieb mit automatischer Erneuerung. Sie richtet sich an Betreiber einer SeDat-Installation unter Linux mit systemd. Alle Domains, die Kontaktadresse und der Upstream in den Beispielen sind Platzhalter. Dateipfade und Dienstname entsprechen der Projekt-Dokumentation. Gleiche sie mit deiner Installation ab.

Grundlage ist [ACME_DNS01.md](ACME_DNS01.md). Die Befehle wurden für diese Anleitung dokumentiert. Die konkrete SeDat-Installation, ihr DNS und die Zertifikatsausstellung wurden dabei nicht live getestet.

## 1. Verstehen, was bei DNS-01 passiert

1. SeDat beantragt über das ACME-Protokoll ein Zertifikat für die Namen aus `acme.domains`.
2. Let’s Encrypt fordert für eine ausstehende Berechtigungsprüfung einen bestimmten TXT-Wert unter `_acme-challenge.<name>` an. SeDat berechnet den Wert und übergibt ihn an den konfigurierten DNS-Provider.
3. Sobald der Wert über öffentliches DNS sichtbar ist, kann Let’s Encrypt die Kontrolle über den Namen prüfen. Die DNS-01-Prüfung benötigt keinen eingehenden Zugriff auf SeDat und insbesondere keinen Port 80.
4. Nach erfolgreicher Prüfung kann SeDat den Auftrag abschließen und das Zertifikat für HTTPS bereitstellen. Temporäre TXT-Werte können nach abgeschlossener Prüfung gezielt entfernt werden.

DNS-01, die TLS-Verbindung und das Routing sind drei getrennte Prüfungen. Die Challenge verwendet TXT-Einträge. Besucher benötigen einen passenden DNS-Eintrag, einen erreichbaren HTTPS-Endpunkt und einen passenden SeDat-Hosteintrag, der Anfragen zum richtigen Backend weiterleitet.

### Welche Namen gehören ins Zertifikat?

| Ziel | Eintrag unter `[acme]` | Typische TXT-Namen |
|---|---|---|
| Nur `www.example.com` | `domains = ["www.example.com"]` | `_acme-challenge.www.example.com` |
| Basisdomain (Apex) und `www` | `domains = ["example.com", "www.example.com"]` | `_acme-challenge.example.com` und `_acme-challenge.www.example.com` |
| Basisdomain und direkte Subdomains | `domains = ["example.com", "*.example.com"]` | Für offene Prüfungen von Apex und Wildcard gegebenenfalls zwei verschiedene Werte unter `_acme-challenge.example.com` |

`*.example.com` deckt beispielsweise `app.example.com` ab. Für `example.com` und für tiefer verschachtelte Namen wie `a.b.example.com` brauchst du zusätzliche passende Zertifikatsnamen. Let’s Encrypt erfordert für Wildcards DNS-01. Bereits gültige Authorizations können wiederverwendet werden. Deshalb ist die Anzahl neuer TXT-Werte je Auftrag variabel. [Let’s Encrypt – Challenge-Typen](https://letsencrypt.org/docs/challenge-types/)

## 2. Voraussetzungen und Vorprüfung

- SeDat ist installiert und seine systemd-Unit ist bekannt. Übliche Pfade sind `/etc/sedat/sedat.toml`, `/var/lib/sedat` und `/run/sedat/admin.sock`. Prüfe, unter welcher Identität die Unit startet, wie SeDat Privilegien abgibt und wer in das Zustandsverzeichnis schreiben darf. Auf einem produktiven Host gehören Änderungen mit Neustart in ein passendes Wartungsfenster. [Installation](INSTALL.md)
- Du kannst die öffentlich delegierte DNS-Zone bearbeiten oder hast eine geeignete DNS-API. SeDat braucht ausgehend Zugriff auf das ACME-Verzeichnis und, je nach Provider, auf Cloudflare oder den Webhook per HTTPS sowie funktionierende DNS-Auflösung. Eine korrekte Systemzeit ist für TLS und ACME wichtig.
- Besucher erreichen HTTPS üblicherweise auf TCP 443. TCP 80 brauchst du optional für den HTTP-Redirect. Prüfe Firewall, Weiterleitungen und bei veröffentlichtem AAAA-Eintrag auch IPv6. Der Beispiel-Listener `0.0.0.0` bindet an IPv4. Passe Listener oder vorgeschaltete Infrastruktur an, wenn du IPv6 anbietest.
- Der Upstream ist vom SeDat-Host erreichbar. Im Beispiel lauscht er auf `127.0.0.1:9080`. Halte den Seda-Upstream intern. Für die Prüfungen werden `dig`, `openssl`, `curl` und optional `socat` benötigt. [SeDat–Seda-Verbindung](CONNECTION.md)

~~~bash
sudo systemctl status sedat --no-pager
sudo systemctl show sedat -p FragmentPath -p DropInPaths -p User -p Group -p ExecStart
sudo ss -ltnp
timedatectl status

dig +short NS example.com
dig +short A www.example.com
dig +short AAAA www.example.com
curl --max-time 10 -sS -o /dev/null -w '%{http_code}\n' \
  -H 'Host: www.example.com' http://127.0.0.1:9080/
~~~

Erwartet werden die Nameserver deiner DNS-Zone und ein Antwortcode, den deine Anwendung für diesen Aufruf liefern soll. Prüfe A/AAAA beziehungsweise CNAME für jeden tatsächlich genutzten Host. Bei aktivem Cloudflare-Proxy zeigen öffentliche Adressabfragen auf den Proxy, und ein externer HTTPS-Test zeigt zunächst dessen Zertifikat. Wie du das SeDat-Zertifikat am Ursprung prüfst, steht in Schritt 4.

Lege vor dem Ändern der Konfiguration eine nur für root lesbare Sicherung an. Merke dir den ausgegebenen Dateinamen.

~~~bash
backup=$(sudo mktemp /root/sedat.toml.XXXXXX)
sudo cp /etc/sedat/sedat.toml "$backup"
printf 'Sicherung: %s\n' "$backup"
~~~

Der dauerhaft gespeicherte ACME-Zustand kann Kontodaten und Schlüssel enthalten. Belasse ihn bei einem Provider- oder Umgebungswechsel, bis du Speicherlayout und Wiederherstellung deiner SeDat-Version kennst.

## 3. DNS-01: zuerst manuell (`file`), optional Cloudflare

**Empfohlen für eigenes DNS / Lab:** Provider `file`, TXT von Hand,  
`dns_propagation_wait_secs` großzügig (z. B. 180). Kurzfassung und Lab:  
[ACME_DNS01.md](ACME_DNS01.md) · [examples/lab_ppc_at/README.md](../examples/lab_ppc_at/README.md).

Ohne öffentliche IP: Zertifikat trotzdem möglich (nur TXT öffentlich); die Website
von außen nicht – lokal über Hosts/`127.0.0.1` testen.

### 3.0 Optional: Cloudflare für automatische TXT-Pflege

### 3.1 Token erstellen und dem Dienst übergeben

1. Vergewissere dich anhand der öffentlich delegierten Nameserver, dass Cloudflare für die betreffende Zone autoritativ ist. Bei einer delegierten Challenge-Zone muss der Provider tatsächlich an der Zielstelle schreiben können.
2. Erstelle in Cloudflare unter **My Profile → API Tokens → Create Token** ein zonenbezogenes API-Token. Verwende **Zone → DNS → Edit** für TXT-Einträge und **Zone → Zone → Read** für den von SeDat dokumentierten Zonen-Lookup. Beschränke die Ressource auf die betroffene Zone. [Cloudflare – API-Token erstellen](https://developers.cloudflare.com/fundamentals/api/get-started/create-token/)
3. Hinterlege das Token als `SEDAT_CLOUDFLARE_API_TOKEN` für den systemd-Dienst. Das folgende Beispiel verwendet eine root-lesbare Environment-Datei. Übergib das Token über den Editor, damit der Wert nicht im Shell-Verlauf erscheint. Lass Konfiguration, Git, Logs und Screenshots frei vom Token.

~~~bash
sudo install -d -o root -g root -m 0700 /etc/sedat/secrets
sudoedit /etc/sedat/secrets/acme.env
sudo chown root:root /etc/sedat/secrets/acme.env
sudo chmod 0600 /etc/sedat/secrets/acme.env
sudo systemctl edit sedat
~~~

Inhalt von `/etc/sedat/secrets/acme.env` mit dem tatsächlichen Token anstelle des Platzhalters:

~~~ini
SEDAT_CLOUDFLARE_API_TOKEN=HIER_DAS_TOKEN_EINTRAGEN
~~~

Inhalt des Drop-ins:

~~~ini
[Service]
EnvironmentFile=/etc/sedat/secrets/acme.env
~~~

~~~bash
sudo systemctl daemon-reload
~~~

Eine beliebige Datei wie `/var/lib/sedat/cloudflare.token` wird laut dokumentierter Konfiguration nicht automatisch eingelesen. Als Schnittstellen sind die Umgebungsvariable und das Konfigurationsfeld `cloudflare_api_token` beschrieben. Behandle auch die Prozessumgebung als vertraulich. [SeDat-Konfiguration](CONFIG.md)

### 3.2 Eine Website im Staging konfigurieren

Bearbeite die vorhandene `/etc/sedat/sedat.toml`. Führe die Ausschnitte mit vorhandenen Tabellen zusammen. Insbesondere gehören `[server]`, `[tls]` und `[acme]` jeweils nur einmal in die Datei. Übernimm die vorhandenen Listener, Unit-Vorgaben und Routen, soweit sie zu deinem Setup passen.

~~~toml
schema_version = 1

[server]
listen = "127.0.0.1:8080"
listen_tls = "0.0.0.0:443"
# http_redirect_listen = "0.0.0.0:80"
user = "sedat"
group = "sedat"
state_dir = "/var/lib/sedat"
admin_socket = "/run/sedat/admin.sock"

[tls]
enabled = true

[acme]
enabled = true
directory = "staging"
email = "admin@example.com"
domains = ["www.example.com"]
dns_provider = "cloudflare"
# cloudflare_zone_id = "DEINE_ZONE_ID"  # optional, sonst Zonen-Lookup
ari = true
renew_days_before = 30

[[routes.hosts]]
host = "www.example.com"

[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
~~~

Der Beispiel-HTTP-Listener ist lokal und verwendet Port 8080. Gib einem optionalen Redirect einen separaten freien Bind-Endpunkt, da zwei Listener am gleichen Socket kollidieren können. Prüfe, ob die Unit das Binden an 443 und optional 80 erlaubt. Wenn zuvor statische Zertifikatsdateien konfiguriert waren, kläre die Priorität von statischem TLS und ACME anhand deiner Version vor der Umstellung. [SeDat-Konfiguration](CONFIG.md)

### 3.3 Apex plus Wildcard konfigurieren

Ändere im bestehenden Abschnitt `[acme]` die Zeile `domains` zu:

~~~toml
domains = ["example.com", "*.example.com"]
~~~

Lege DNS und Routen für die tatsächlich genutzten Namen an. Verwendest du `www.example.com` weiterhin, behalte dessen Route. Ergänze zum Beispiel:

~~~toml
[[routes.hosts]]
host = "example.com"

[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"

[[routes.hosts]]
host = "app.example.com"

[[routes.hosts.paths]]
prefix = "/"
upstream = "http://127.0.0.1:9080"
~~~

Wenn beide Prüfungen neu und gleichzeitig offen sind, müssen beide TXT-Werte während der Validierung unter `_acme-challenge.example.com` stehen. TXT-Werte werden als getrennte Records am selben Namen angelegt.

### Quellcodebefund vor der Korrektur am 5. Dezember 2026

**Der geprüfte SeDat-Stand legt die beiden Werte für Apex und Wildcard nicht gemeinsam am von Let’s Encrypt erwarteten Namen ab. Beim Cleanup kann er auch TXT-Einträge anderer Aufträge löschen.** Die Aussage gilt für die im Projektordner gelesenen Rust-Dateien und die in `Cargo.lock` festgelegte Version `instant-acme 0.8.5`. Die Prüfung erfolgte am Quellcode, ohne Live-Auftrag oder Änderungen an der DNS-Zone.

1. **Wildcard landet beim falschen DNS-Namen.** In `src/acme/renew.rs`, Zeilen 299–314, wandelt SeDat `authz.identifier()` per `to_string()` um und reicht das Ergebnis an `dns.present` weiter. `instant-acme` ergänzt dabei für eine Wildcard das Präfix `*.`. In `src/acme/dns.rs`, Zeilen 119–122, entfernt `challenge_fqdn` nur abschließende Punkte. Damit versucht SeDat, für Apex `_acme-challenge.example.com` und für Wildcard `_acme-challenge.*.example.com` zu verwenden. Let’s Encrypt erwartet beide Werte unter `_acme-challenge.example.com`, wenn beide Prüfungen offen sind. SeDat meldet jede Challenge nach `present` zur Prüfung an und wartet erst anschließend auf den Status des gesamten Auftrags. [SeDat – ACME-Ablauf](https://drive.google.com/file/d/1QIdsFzUI615k4dCRGPHdemMBjH5UE2Qh/view) · [instant-acme – Identifier-Formatierung](https://docs.rs/instant-acme/0.8.5/src/instant_acme/types.rs.html#705-717) · [RFC 8555, § 7.1.3](https://www.rfc-editor.org/rfc/rfc8555#section-7.1.3) · [RFC 8555, § 8.4](https://www.rfc-editor.org/rfc/rfc8555#section-8.4)
2. **Beim Anlegen werden vorhandene Werte ersetzt.** In `src/acme/dns.rs`, Zeilen 270–296 und 316–354, fragt `list_txt_ids` per TXT-Typ und DNS-Name ab. `present` löscht alle so zurückgegebenen Record-IDs, bevor es den neuen Wert anlegt. Würde nur der Wildcard-Name korrigiert, würde der zweite Aufruf für denselben Namen den ersten Wert wieder entfernen. Der Provider speichert die beim Anlegen vergebene Record-ID nicht. [SeDat – Cloudflare-Provider](https://drive.google.com/file/d/1Q3wU0ggt8mtNu9aKrYxD_GXDDg_DNtTJ/view)
3. **Cleanup unterscheidet keine eigenen und fremden Werte.** `cleanup(domain)` verwendet dieselbe Abfrage nach Typ und Name und löscht jede zurückgegebene Record-ID. Ein Vergleich mit dem ursprünglichen TXT-Wert oder mit einer beim Anlegen gespeicherten Record-ID fehlt. Der ACME-Ablauf ruft Cleanup erst nach Erhalt des Zertifikats für die konfigurierten Domains auf und ignoriert seine Rückgabefehler. Bei einem vorzeitigen Abbruch können deshalb Challenge-Einträge zurückbleiben. [SeDat – Cloudflare-Provider, Zeilen 358–380](https://drive.google.com/file/d/1Q3wU0ggt8mtNu9aKrYxD_GXDDg_DNtTJ/view) · [SeDat – ACME-Ablauf, Zeilen 352–374](https://drive.google.com/file/d/1QIdsFzUI615k4dCRGPHdemMBjH5UE2Qh/view)

**Auswirkung für den Betrieb vor der Korrektur.** Apex plus explizite Hosts wie `www` und `app` sind mit voneinander getrennten Challenge-Namen möglich, sofern die betreffenden Namen ausschließlich von dieser SeDat-Instanz verwaltet werden. Ein Wechsel zu `file` oder `webhook` behebt im alten Stand den falsch weitergereichten Namen allein nicht. Der Cloudflare-Provider ist bereits in diesem Stand implementiert. Die Stub-Notiz in `OPERATIONS.md` beschreibt einen älteren Stand. [SeDat – Provider-Auswahl, Zeilen 85–108](https://drive.google.com/file/d/1Ix5JlwdUcZatDkeQnqbLF73zXsXddQIp/view)

## 4. Staging starten und den gesamten Weg prüfen

Validiere die Konfiguration, dann starte den Dienst neu. Diese erste Zeile entspricht dem üblichen Aufruf als Benutzer `sedat`. Verwende bei abweichender Installation das Binary aus `ExecStart` und die dort maßgebliche Identität. Ein direkt per `sudo -u` gestarteter Prozess lädt systemds `EnvironmentFile` nicht. Falls `--validate` das Token verlangt, verwende den folgenden Alternativaufruf mit derselben Environment-Datei und Dienstidentität, sofern deine Unit tatsächlich als `sedat` startet. Der Alternativaufruf prüft die Konfiguration, übernimmt jedoch keine weiteren Einstellungen deiner Unit.

~~~bash
sudo -u sedat sedat --config /etc/sedat/sedat.toml --validate

# Alternative für die Prüfung mit der Environment-Datei
sudo systemd-run --wait --pipe --collect \
  --property=User=sedat \
  --property=EnvironmentFile=/etc/sedat/secrets/acme.env \
  /usr/local/bin/sedat --config /etc/sedat/sedat.toml --validate
~~~

Führe den Neustart nach erfolgreicher Validierung aus. Für die Erstaktivierung und den Wechsel des ACME-Verzeichnisses sieht die SeDat-Anleitung einen Prozessneustart vor.

~~~bash
sudo systemctl restart sedat
sudo systemctl status sedat --no-pager
sudo journalctl -u sedat --since '15 minutes ago' --no-pager
~~~

### TXT auf autoritativen Servern und öffentlichen Resolvern prüfen

Öffne dafür bei Bedarf ein zweites Terminal. Beim Cloudflare-Provider kann der Eintrag zwischen zwei Abfragen schon wieder verschwunden sein. Prüfe während einer laufenden Challenge. Setze für Apex plus Wildcard `challenge=_acme-challenge.example.com`. Bei Delegation frage zusätzlich das CNAME-Ziel beziehungsweise die für den Challenge-Namen autoritativen Nameserver ab.

~~~bash
zone=example.com
challenge=_acme-challenge.www.example.com
for ns in $(dig +short NS "$zone"); do
  dig @"$ns" "$challenge" TXT +norecurse +noall +comments +answer
done
dig @1.1.1.1 "$challenge" TXT +noall +comments +answer
dig @8.8.8.8 "$challenge" TXT +noall +comments +answer
~~~

Vergleiche die erwarteten TXT-Werte mit den Antworten. Autoritative Antworten zeigen, was die Zone ausliefert. Öffentliche Resolver können wegen Caching noch abweichen. Mehrere erfolgreiche Abfragen sind ein Indiz für Sichtbarkeit. Maßgeblich für die Ausstellung bleibt der ACME-Status. [Let’s Encrypt – DNS-01](https://letsencrypt.org/docs/challenge-types/)

### Zertifikat und Route prüfen

Bei einem Socket mit Dateisystemberechtigungen und ohne Admin-Token:

~~~bash
printf 'cert\n' | socat - UNIX-CONNECT:/run/sedat/admin.sock
~~~

Bei aktiviertem Admin-Token sende zuerst `AUTH` über dieselbe Verbindung. Verwende die sicher bereitgestellte Variable und die für den Socket berechtigte Identität.

~~~bash
printf 'AUTH %s\ncert\n' "$SEDAT_ADMIN_TOKEN" \
  | socat - UNIX-CONNECT:/run/sedat/admin.sock
~~~

Prüfe anschließend vom SeDat-Host den Listener mit dem gewünschten SNI-Namen. `127.0.0.1:443` passt zum IPv4-Beispiel. Bei anderer Bind-Adresse ersetze den Endpunkt. Domain im SNI behalten.

~~~bash
host=www.example.com
openssl s_client -connect 127.0.0.1:443 -servername "$host" </dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
~~~

Erwartet werden ein ausgestelltes Staging-Zertifikat, die gewünschten SAN-Namen und sinnvolle Gültigkeitsdaten. Der öffentliche Browser-Vertrauensspeicher akzeptiert die Staging-Kette üblicherweise nicht. Für einen reinen Routingtest direkt am lokalen Staging-Listener kannst du vorübergehend `--insecure` verwenden. Der Aufruf prüft die Antwort der Anwendung.

~~~bash
curl --insecure --resolve www.example.com:443:127.0.0.1 \
  --max-time 10 -i https://www.example.com/
~~~

Wiederhole den Test für jeden konfigurierten Host. Schließe Staging erst ab, wenn Ausstellung, erwartete SANs und die vorgesehenen Routen geprüft sind. Bei einem bereits öffentlichen Dienst kann das Staging-Zertifikat Besucherwarnungen auslösen. Verwende dafür eine geeignete Testinstallation oder ein geplantes Wartungsfenster. [Let’s Encrypt – Staging-Umgebung](https://letsencrypt.org/docs/staging-environment/)

## 5. Production umstellen und Erneuerung überwachen

1. Setze im bestehenden `[acme]`-Block `directory = "production"`. Validiere wie oben und starte SeDat neu.
2. Verfolge Dienstlog und Admin-Befehl `cert`. Prüfe am Ursprung, dass SeDat tatsächlich ein öffentlich vertrauenswürdiges Zertifikat mit den gewünschten Namen ausliefert. Falls weiter Staging aktiv erscheint, prüfe gestartete Konfigurationsdatei, ACME-Status und Zustandsverzeichnis. Kläre, wie deine Version bereits vorhandene Zertifikate oder Accounts beim Verzeichniswechsel behandelt, bevor du gespeicherte Daten anfasst.
3. Prüfe nach erfolgreicher Ausstellung von einem Client aus Vertrauenskette, Hostname und HTTP-Antwort. Falls Cloudflare vor SeDat terminiert, prüfe zusätzlich das Origin-Zertifikat direkt. Bei einem dafür geeigneten Client setzt `--resolve` sowohl die Zieladresse als auch den korrekten Hostnamen für TLS und HTTP.

~~~bash
host=www.example.com
openssl s_client -connect "$host:443" -servername "$host" \
  -verify_hostname "$host" -verify_return_error -brief </dev/null
curl --max-time 15 -i "https://$host/"

# Direkt am SeDat-Host, wenn dessen Listener auf Loopback erreichbar ist
curl --resolve www.example.com:443:127.0.0.1 \
  --max-time 15 -i https://www.example.com/
~~~

4. Prüfe bei aktiviertem Redirect auch `curl --max-time 10 -I http://www.example.com/`. Erwartet werden ein Redirect-Status und die vorgesehene HTTPS-Adresse im `Location`-Header.
5. Belasse `ari = true`. ARI steht für ACME Renewal Information. SeDat bevorzugt damit das Erneuerungsfenster der CA und fällt laut Projektdoku bei fehlendem oder nicht abrufbarem ARI auf `notAfter - renew_days_before` zurück. Mit `30` ist der Fallback 30 Tage vor Ablauf. Bei Fehlern beschreiben die Betriebsunterlagen einen erneuten Versuch mit Backoff und die weitere Nutzung des bisherigen Zertifikats. Prüfe Erneuerung im Betrieb anhand von neuem Ausstellungszeitpunkt beziehungsweise neuer Seriennummer, Log und weiterhin funktionierendem HTTPS. [SeDat – ARI](phases/P10_08_acme_ari.md) · [Let’s Encrypt – Rate-Limits](https://letsencrypt.org/docs/rate-limits/)
6. Nutze Ablaufdatum, Admin-`cert`, das konfigurierte Audit-JSONL und vorhandene Metriken zur Überwachung. Admin-Socket und Metriken bleiben auf den vorgesehenen lokalen beziehungsweise administrativen Zugriff begrenzt. [Betriebsdokumentation](OPERATIONS.md)

Bei einem Rückschritt stelle die vorherige Konfiguration und gegebenenfalls den zuvor wirksamen Unit-Stand aus deiner Sicherung wieder her. Validiere, lade systemd nach Unit-Änderungen neu und starte SeDat. Prüfe anschließend Zertifikat und Route erneut. Dokumentiere die Ursache, bevor du weitere Production-Aufträge startest.

## 6. Alternativen zu Cloudflare

### `file` – TXT von Hand setzen

Die Variante eignet sich zum Lernen und für Umgebungen ohne DNS-API. Solange ein Mensch die TXT-Werte pflegt, braucht auch jede neue Challenge bei der Erneuerung einen rechtzeitigen Eingriff.

~~~toml
[acme]
enabled = true
directory = "staging"
email = "admin@example.com"
domains = ["www.example.com"]
dns_provider = "file"
dns_file = "/var/lib/sedat/acme-dns-challenge.txt"
ari = true
renew_days_before = 30
~~~

1. Prüfe die Schreibrechte für das Verzeichnis von `dns_file`. Validiere und starte im Staging. Halte Dienstlog und DNS-Verwaltung bereit.
2. Lies den aktuell ausgegebenen Challenge-Namen und den vollständigen Wert aus der Datei. Bestätige im Staging, wie die installierte Version den TXT-Wert ausgibt, wie lange sie wartet und wodurch sie die Challenge bei der CA als bereit meldet. Starte während einer laufenden manuellen Challenge nicht vorschnell neu, da ein neuer Auftrag andere Werte liefern kann.
3. Lege im DNS einen TXT-Record mit dem ausgegebenen Wert an. Im Zonen-Editor für `example.com` ist der relative Name oft `_acme-challenge.www`. Bei Eingabe eines FQDN prüfe, ob das System die Zone automatisch anhängt. Ein vollständiger Eintrag sieht schematisch so aus:

~~~text
_acme-challenge.www.example.com. IN TXT "<Wert aus der aktuellen Datei>"
~~~

4. Prüfe öffentliche Sichtbarkeit wie in Schritt 4. Beobachte Admin-Status und Log bis zur erfolgreichen Validierung beziehungsweise Ausstellung. Falls SeDat die CA bereits vor der DNS-Änderung benachrichtigt, kläre am konkreten Build, ob der manuelle Ablauf mit dessen Zeitfenster zuverlässig funktioniert.
5. Bei einem für Wildcards korrigierten Build müssen beide aktuellen Werte bei zwei offenen Prüfungen am gleichen Namen stehen. Prüfe, ob der Dateiprovider sie rechtzeitig anzeigt. Entferne nach Abschluss nur die TXT-Werte dieses Auftrags.

### `webhook` – eigene DNS-Automatisierung anschließen

Der Webhook passt, wenn ein Dienst TXT-Einträge in deinem DNS-System pflegen kann, beispielsweise über eine Route-53- oder PowerDNS-Integration. Ergänze im vorhandenen Staging-Block:

~~~toml
dns_provider = "webhook"
dns_webhook_url = "https://hooks.example.com/dns01"
# Optionaler Bearer über SEDAT_DNS_WEBHOOK_BEARER in der Environment-Datei
~~~

1. Stelle einen von SeDat erreichbaren HTTPS-Endpunkt mit passender Authentifizierung bereit. Verwende für die DNS-API möglichst eng begrenzte Rechte.
2. SeDat sendet laut Provider-Doku per `POST` JSON mit `action`, `domain`, `fqdn` und gegebenenfalls `token`. Prüfe am eingesetzten Build die konkreten Aktionswerte, wann `token` mitkommt und ob es bereits den zu publizierenden TXT-Wert enthält.
3. Bei erfolgreichem Anlegen oder Entfernen erwartet SeDat eine 2xx-Antwort. Lege unterschiedliche Werte am selben Namen parallel an, behandle Wiederholungen sicher und entferne bei Cleanup gezielt den Wert des betreffenden Auftrags. Verifiziere im Staging, ob SeDat oder der Webhook auf die öffentliche DNS-Sichtbarkeit wartet. Nutze Fehlerantworten für fehlgeschlagene DNS-Operationen und lass Bearer-Werte aus dem Log.
4. Teste Anlegen, Sichtbarkeit, Zertifikatsausstellung, gezieltes Cleanup und den Umgang mit einem fehlgeschlagenen Aufruf. [SeDat – DNS-Provider](phases/P13_02_dns_providers.md)

## 7. Fehlerbehebung

| Symptom | Prüfung und nächster Schritt |
|---|---|
| Validierung oder Start scheitert | Prüfe TOML auf doppelte Tabellen, Umgebungsvariablen im Dienstkontext, Verzeichnisrechte und `journalctl -u sedat`. Bei Bind-Fehlern Ports mit `sudo ss -ltnp` und die Unit-Rechte vergleichen. |
| Cloudflare meldet eine fehlende Zone oder verweigert den Zugriff | Vergleiche öffentliche NS-Delegation, Token-Scope, DNS-Edit, Zone-Read und eine eingetragene Zone-ID. Prüfe API-Erreichbarkeit und ob das Token dem systemd-Dienst zur Verfügung steht. |
| Challenge läuft ab, TXT fehlt | Prüfe Namen, mögliche doppelt angehängte Zonensuffixe, CNAME/NS-Delegation, autoritative Antworten und Resolver-Caches. Warte bei sichtbar werdenden Änderungen angemessen und vermeide Production-Neustarts in Schleife. |
| Nur ein TXT-Wert bei Apex plus Wildcard | Bei zwei offenen Authorizations prüfe Challenge-FQDN (kein `*.` im DNS-Namen) und ob Cloudflare/`file` beide Werte parallel halten (seit v0.1.45). |
| Viele TXT-Werte oder große DNS-Antwort | Entferne eindeutig veraltete Challenge-Werte. Bewahre aktive und fremde Werte. |
| CAA-Fehler oder DNS-`SERVFAIL` | Prüfe CAA auf dem betroffenen Namen und seinen Eltern, für Wildcards gegebenenfalls `issuewild`, sowie Delegation und DNSSEC. `dig CAA www.example.com` und `dig CAA example.com` liefern erste Anhaltspunkte. [Let’s Encrypt – CAA](https://letsencrypt.org/docs/caa/) |
| Zertifikat vertrauenswürdig, aber falscher Name | Prüfe SANs und SNI. Für Apex braucht das Zertifikat den Apex-Namen; für tiefere Subdomains zusätzliche passende Namen. Vergleiche bei Proxy-Betrieb Edge- und Origin-Zertifikat. |
| TLS funktioniert, aber Anwendung liefert 404/ 502 oder die falsche Seite | Prüfe Host- und Pfadroute, Upstream-Adresse, den erwarteten Host-Header und die direkte Backend-Antwort vom SeDat-Host. |
| Staging funktioniert, Production nicht | Prüfe wirksame Konfigurationsdatei, Neustart, Verzeichnis, Account-/Zertifikatszustand, die konkrete ACME-Fehlermeldung und gegebenenfalls `Retry-After`. Teste Korrekturen zunächst im Staging. |
| Admin-`cert` nicht erreichbar | Prüfe Pfad, Betriebszustand, Socket-Berechtigungen und bei aktiviertem Token den `AUTH`-Schritt. |

## 8. Build und Staging-Prüfung am 5. Dezember 2026

**Vollständiger Linux-Build bestanden.** Gebaut wurde SeDat mit den Korrekturen an `src/acme/dns.rs` und `src/acme/renew.rs` (Wildcard-FQDN, Multi-TXT, ID-Cleanup; seit v0.1.45 zusätzlich ohne Bootstrap-DNS und mit Multi-TXT im `file`-Provider). Rust 1.100.0 hat alle Cargo-Ziele und Features mit den Versionen aus `Cargo.lock` gebaut. Nach dem separaten Herunterladen fehlender öffentlicher Abhängigkeiten liefen Build und Tests offline im Linux-Container.

~~~bash
cargo build --locked --offline --all-targets --all-features
cargo test --locked --offline --all-features --lib acme::
~~~

**17 von 17 ACME-Tests bestanden.** Der Cloudflare-Regressionstest simuliert eine Zone mit einem bereits vorhandenen fremden TXT-Eintrag. SeDat legt zwei unterschiedliche Werte für Apex und Wildcard unter demselben Namen an. Wiederholtes Anlegen des identischen Werts erzeugt in diesem Auftrag keinen weiteren Eintrag. Beim Cleanup bleiben die fremden Daten erhalten. Der Provider verwendet dafür die Record-IDs, die Cloudflare beim Anlegen zurückliefert. [Korrigierter DNS-Provider](https://drive.google.com/file/d/1Q3wU0ggt8mtNu9aKrYxD_GXDDg_DNtTJ/view) · [Korrigierter ACME-Ablauf](https://drive.google.com/file/d/1QIdsFzUI615k4dCRGPHdemMBjH5UE2Qh/view)

**Live-Staging mit Cloudflare und Let’s Encrypt noch offen.** Das öffentliche Staging-Verzeichnis war aus Docker erreichbar. Für den eigentlichen Auftrag fehlen eine für den Test vorgesehene Cloudflare-Zone und eine sichere Quelle für ein auf diese Zone beschränktes API-Token. Es wurden kein ACME-Auftrag gestartet und keine öffentlichen DNS-Einträge geändert. [Let’s Encrypt – Staging-Verzeichnis](https://acme-staging-v02.api.letsencrypt.org/directory)

Beim Live-Test mit frischem ACME-Zustand prüfen, ob beide Authorizations offen sind, beide erwarteten TXT-Werte gleichzeitig auf den autoritativen Nameservern stehen, das Staging-Zertifikat beide SANs enthält und der vorher vorhandene fremde TXT-Wert erhalten bleibt. Der ACME-Bootstrap legt seit v0.1.45 **kein** DNS-`present` mehr für Self-Signed an (kein Platzhalter-TXT `self-signed-dev`). [SeDat – ACME-Ablauf](https://drive.google.com/file/d/1QIdsFzUI615k4dCRGPHdemMBjH5UE2Qh/view)

## 9. Offene Prüfpunkte für die eingesetzte Version

- **Cloudflare im Live-Staging:** Bestätige das mit dem Regressionstest geprüfte Verhalten an der vorgesehenen Cloudflare-Zone und verfolge auch das Cleanup eines abgebrochenen Auftrags. Siehe Abschnitt 8 für die Prüfschritte.
- **Manueller Provider und Webhook:** Der Dateiprovider hängt seit v0.1.45 mehrere TXT-Zeilen an denselben FQDN an. Bestätige Wartezeit und Auslöser der Validierung im Staging. Prüfe beim Webhook die exakten Aktionswerte, die Bedeutung von `token`, Wiederholungen, parallele Werte am selben Namen und die Warteverantwortung für DNS-Sichtbarkeit.
- **Staging → Production:** Bestätige, dass der Neustart mit der tatsächlich geladenen Konfiguration ein Production-Zertifikat liefert. Prüfe dabei die Wiederverwendung oder Trennung vorhandener Accounts und Zertifikate, ohne den bisherigen Zustand für den Test zu entfernen.
- **Betriebsumgebung:** Prüfe den tatsächlichen Service-Benutzer, die Übergabe der Environment-Datei, Port-Bindings, IPv6/Proxy-Wege, Admin-Authentifizierung und das für Besucher sowie am Ursprung präsentierte Zertifikat. Bestätige mit mindestens einer beobachteten Erneuerung, dass der gewählte Provider weiter funktioniert.

## Weitere SeDat-Dokumentation

- [Installation](INSTALL.md) · [Konfigurationsreferenz](CONFIG.md) · [Betrieb, Admin, ARI und Pebble](OPERATIONS.md)
- [Vollständige Beispielkonfiguration](../examples/config/full.example.toml) · [ACME-Staging-Beispiel](../examples/acme_staging/README.md)
- [Verbindung zum Seda-Backend](CONNECTION.md) · [PQC-Schlüsselaustausch](PQC.md). Die PQC-Konfiguration ist unabhängig von der DNS-01-Challenge.
