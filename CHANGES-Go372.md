# Go372 – nDPI-4.14-Content-Matches für Mozilla, Vivox, DigitalOcean und RUTUBE

Go372 portiert den nDPI-4.14-Content-Match-Pfad für vier zusätzliche
Anwendungsnamen in die native Go-Flow-Auflösung. Die Erkennung verwendet die
bereits vom Aggregator aufgelösten Hostnamen (DNS-/SNI-/Netify-Hostquellen,
Reverse-DNS ausdrücklich ausgeschlossen) sowie bei den passenden Regeln die
IP-Adresse des entfernten Server-Endpunkts. Es wird kein separater HTTP-Host-
Payloadparser behauptet.

## Portierte nDPI-4.14-Regeln

| nDPI-Name | nDPI-ID | Host-Suffixe | IPv4-Content-Matches |
|---|---:|---|---|
| Mozilla | 125 | `mozilla.com`, `mozilla.net`, `mozilla.org`, `mozgcp.net` | – |
| Vivox | 441 | `vivox.com` | `85.236.96.0/21`, `188.42.95.0/24`, `188.42.147.0/24` |
| DigitalOcean | 442 | `digitalocean.com` | vollständige generierte IPv4-Präfixliste aus nDPI 4.14 |
| RUTUBE | 443 | `rutube.ru` | – |

Die nDPI-DigitalOcean-Datei `ndpi_digitalocean_match.c.inc` enthält 1.025
IPv4-CIDRs. Go372 coalesced diese verlustfrei zu 94 sortierten,
überlappungsfreien Start-/Endbereichen. Es werden keine IPv6-Netze hinzugefügt,
keine externen IP-Feeds zur Laufzeit abgefragt und keine nicht in der
4.14-Quelldatei enthaltenen Präfixe ergänzt. Die Suche erfolgt binär über die
Bereichsenden.

Hostvergleiche sind ASCII-/DNS-case-insensitive, entfernen einen abschließenden
Punkt und verlangen eine Domain-Grenze. `evilmozilla.org` oder
`digitalocean.com.attacker.test` werden deshalb nicht akzeptiert. Eine
spezifische vorhandene Netify-/DNS-/Native-App-Klassifikation wird nicht durch
einen dieser Content-Matches ersetzt. Vorherige `ndpi-content`-Labels werden
bei jeder Flow-Auflösung erneut ausgewertet, damit ein geänderter Host nicht
als dauerhaftes Ergebnis bestehen bleibt.

## Netify-App-Metadaten – getrennt von Protokoll-IDs

Die aktuelle veröffentlichte Netify-App-Ebene belegt für zwei Namen konkrete
App-Metadaten:

| Anwendung | Netify-App-ID | App-Tag | App-Kategorie |
|---|---:|---|---|
| DigitalOcean | 10316 | `netify.digitalocean` | Hosting, ID 36 |
| Mozilla | 12023 | `netify.mozilla` | Business, ID 5 |

Diese IDs werden nur als `DetectedApplication` ausgegeben. Go372 setzt sie
**nicht** als `DetectedProtocol`; die nDPI-IDs 125/442 sind keine Netify-
Protokoll-IDs. Insbesondere ist Netify-Protokoll-ID 125 bereits für Skype for
Business belegt. Firefox ist eine weitere, getrennte Netify-App (ID 10080,
`netify.firefox`); der nDPI-4.14-Match `Mozilla` wird nicht fälschlich in
`Firefox` umbenannt.

Für Vivox und RUTUBE weist der aktuell geprüfte Netify-App-/Protokollkatalog
keine passende eigene ID aus. Go372 liefert daher nur die erkannten
Anwendungsnamen `Vivox` und `RUTUBE`; App-ID, Protokoll-ID und Master-ID
bleiben null. Eine vorhandene externe `netify-apps.conf` kann weiterhin eine
konkrete lokale App-Signatur liefern und hat wie bisher Vorrang.

Die statische App-Metadatenauflösung ist getrennt von `netifyProtocolInfo`:
Anwendungs-ID und App-Kategorie werden auch bei Flow-Events und Kategorie-
Fallbacks verwendet, ohne einen nicht belegten Protokoll-Mapping-Eintrag zu
erzeugen.

## Tests und Grenzen

Neue Regressionen prüfen die vier Host-Regelgruppen einschließlich
Domain-Grenzen, die positiven und negativen DigitalOcean-/Vivox-IP-Bereiche,
die sortierte/überlappungsfreie 94-Bereichstabelle, Flow-Auflösung,
Neubewertung nach Hostwechsel, Vorrang einer spezifischen Netify-App,
Anwendungs-ID-/Tag-/Kategorie-Metadaten sowie Flow-Event-Ausgabe ohne
synthetische Protokoll-IDs für Vivox/RUTUBE.

**Verifikation Go372:** Die neuen Host-/IP-/Flow-/Metadaten-Regressionen
bestehen normal und mit `-race` (fokussierte Gruppen, einschließlich des
Reverse-DNS-Negativfalls). `go vet` für `internal/traffic` und der Daemon-Build
bestehen. Paket- und Dependency-Verify, Build-Orchestrierungs-Fixture und
SDK-Orchestrierungs-Fixture für OpenWrt SDK 24.10.6 bestehen. Die SDK-Fixture
simuliert die SDK-Konfiguration und legt Fixture-IPKs ab; sie ist kein echter
OpenWrt-SDK-/IPK-Build.

Die lokalen Go-Tests, Vet und der Daemon-Build verwenden weiterhin einen
außerhalb des Archivs liegenden temporären LibInjection-API-Compile-Stub; das
bestätigt keine SQLi-Erkennung oder echte LibInjection-Integration. Die
Target-Matrix-Prüfung konnte die gepinnte LibInjection-Quelle wegen des hier
nicht erreichbaren Go-Modulproxys nicht laden. Ein vollständiger unselektierter
Testlauf der gesamten `internal/traffic`-Suite ist nicht als bestanden
bestätigt. Router-/NSS-Hardwaretests wurden nicht ausgeführt.

**OpenWrt 24.10 bleibt Mindestziel.** `go.mod` bleibt `go 1.22`; die
OpenWrt-24.10-Go-1.23-Hosttoolchain wird nicht angehoben.

## Quellreferenzen

- nDPI 4.14 [`ndpi_protocol_ids.h`](https://github.com/ntop/nDPI/blob/4.14/src/include/ndpi_protocol_ids.h)
- nDPI 4.14 [`ndpi_content_match.c.inc`](https://github.com/ntop/nDPI/blob/4.14/src/lib/ndpi_content_match.c.inc)
- nDPI 4.14 generierte [`ndpi_digitalocean_match.c.inc`](https://github.com/ntop/nDPI/blob/4.14/src/lib/inc_generated/ndpi_digitalocean_match.c.inc)
- nDPI 4.14 [`ndpi_main.c`](https://github.com/ntop/nDPI/blob/4.14/src/lib/ndpi_main.c) (`ndpi_match_hostname_protocol`)
- Netify [Application Catalog](https://www.netify.ai/documentation/agent/applications/catalog)
- Netify [Application Categories](https://www.netify.ai/documentation/agent/applications/categories)
- Netify Agent 4.5.13 [`nd-protos.h`](https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-protos.h)
