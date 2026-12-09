# Go258 – erste native Go-Anwendungsnamenerkennung ohne Netifyd-Pflicht

Go258 beginnt die Ablösung von Netifyd als zwingender Quelle fuer
Anwendungsnamen. Die Conntrack-basierte Statistik, Flow-Zaehlung und
Aggregation bleiben unveraendert. Neu ist eine native Go-Klassifizierung von
DNS-/TLS-Hostnamen anhand derselben V2Fly-Domain-Datenbank, die bereits der
DNS-Beobachter verwendet.

## Native App-Namensauflösung

- `native_apps.go` laedt die V2Fly-Domain-Tabelle atomar und erkennt Updates
  nach dem atomaren Austausch der Datei.
- Exakte Domains, laengste passende Domain-Suffixe und Keyword-Regeln folgen
  derselben Prioritaet wie der bestehende DNS-Resolver. Die Regelwahl wurde
  ueber `classifyDomainApp()` zentralisiert.
- Klassifizierte SNI-Hostnamen koennen damit auch dann einen Anwendungsnamen
  erhalten, wenn der DNS-Request nicht beobachtet wurde oder DNS-Namen in der
  Konfiguration deaktiviert sind.
- Die Klassifizierung laeuft im Aggregator und speist dieselben App-, Host- und
  Top-Flow-Totals wie die bisherigen Labels. Conntrack bleibt die Quelle der
  Byte-/Paketzaehlung.
- Ein begrenzter Host-Cache verhindert wiederholte Regel-Scans pro Poll;
  exakte und Suffixregeln sind indiziert, Keywordregeln werden einmal sortiert.

## Netifyd bleibt vorerst optional

Ein konkretes Netify-DPI-Label behaelt Vorrang vor der nativen Domainregel.
Netifyd wird beim Start nur dann als zusaetzlicher `apps`-Reader gestartet,
wenn Binary oder bekannter Socket tatsaechlich verfuegbar sind. Ist Netifyd
nicht installiert, bleibt `apps=1` aktiv und die native Go-Erkennung laeuft
weiter. Der OpenWrt-Paketstand hat keine direkte Netifyd-Abhaengigkeit.

Damit ist Netifyd in Go258 keine Startvoraussetzung mehr, aber noch nicht
vollstaendig entfernt: Es kann weiterhin zusaetzliche DPI-Erkennungen liefern,
die reine Hostname-Regeln nicht ableiten koennen.

## Capture- und Updater-Lebenszyklus

- Der gemeinsame AF_PACKET-Capture startet, wenn `apps=1` **oder**
  `dns_names=1` gesetzt ist.
- DNS-Paketdekodierung und DNS-Map-Erzeugung bleiben an `dns_names` gebunden.
  Der TLS-SNI-Pfad bleibt bei aktivierter nativer App-Erkennung aktiv, auch
  wenn DNS-Namenaufzeichnung abgeschaltet ist.
- Die V2Fly-Datenbank wird bei `apps=1` oder `dns_names=1` initialisiert bzw.
  aktualisiert. Der RAM-Cache wird weiterhin durch den vorhandenen
  Domain-Updater gepflegt.
- Die LuCI-Konfiguration erklaert die native Erkennung, den optionalen
  Netify-Zusatznutzen und die gemeinsamen Capture-Interfaces.

## Bewusste Grenzen dieser ersten Stufe

Go258 ersetzt noch keine vollstaendige Deep-Packet-Inspection. Native
Anwendungsnamen entstehen aus sichtbaren DNS-Namen und TCP-TLS-SNI, sofern die
V2Fly-Domain-Datenbank eine passende Regel enthaelt. Insbesondere sind in
Go258 noch nicht enthalten:

- native QUIC Initial / HTTP/3 Hostname-Extraktion;
- TLS-Fingerprint-Klassifizierung (z. B. JA4) als eigenstaendige App-Signatur;
- allgemeine DPI-Protokollsignaturen fuer Apps ohne passende Domain;
- sichere Identifikation bei ECH, DoH/DoT, IP-only-Verbindungen oder
  gemeinsam genutzten CDN-Endpunkten ohne eindeutigen Hostnamen.

Bei solchen Verbindungen bleibt ein generischer Protokoll-/Port-Fallback
moeglich. Optionales Netifyd kann diese Faelle weiterhin ergaenzen. Die
Erkennungsquelle wird intern als `native` markiert; konkrete Netify-Labels
bleiben `netify`.

## Regressionen und Differentialtests

Neue Tests pruefen:

- gemeinsame V2Fly-Regelprioritaet zwischen DNS-Resolver und nativer
  App-Klassifizierung;
- atomare Aktualisierung der Domain-Datenbank und Entfernung alter Regeln;
- SNI -> App-Zuordnung ohne Netifyd einschliesslich App-, Host- und
  Top-Flow-Totals;
- Vorrang eines konkreten Netify-DPI-Labels;
- App-only-Capture bei `apps=1`, `dns_names=0`;
- OpenWrt-Start ohne Netifyd sowie weiterhin optionalen Netify-Reader;
- gesicherte Erstellung des Runtime-Verzeichnisses auch im App-only-Modus.

## Verifikation

Nach dem letzten Code-Stand bestaetigt:

- gezielte native-App-, Capture-, Service-Startup- und OpenWrt-E2E-Tests;
- gezielte Race-Tests fuer native App-Regeln, App-only-Capture und Startup;
- `go test ./... -run '^$'` (Testkompilierung aller Pakete);
- `go vet ./...` und `go build ./...`;
- statische Linux-Builds fuer amd64, arm64, ARMv7 und MIPSLE/softfloat;
- `make verify-layout` und `make test-r7800-sdk-script`;
- Shell-Syntax aller geaenderten Init-/Testskripte sowie `node --check`
  fuer `trafficchart_config.js`.

Einschraenkungen der Verifikation:

- Der vollstaendige Lauf `go test ./internal/traffic -count=1` ueberschritt
  das aeussere 240-Sekunden-Ausfuehrungslimit und ist nicht als bestanden
  gewertet.
- Der OpenWrt-Paket-Build-Mock bestand fuer Legacy-Go und die versionierte
  Toolchain; der ARMv7-Unterlauf wurde beim erneuten Lauf am Zeitlimit
  unterbrochen. Der direkte statische ARMv7-Build bestand separat.
- Es wurde kein echter OpenWrt-SDK-/IPK-Build und keine Hardwareabnahme
  durchgefuehrt.

## Weiterhin offen

- Vollstaendige Laufzeittestsuite und vollstaendiger projektweiter Race-Lauf.
- Native QUIC Initial / HTTP/3 Hostname-Erkennung und weitere DPI-Signaturen.
- Vergleichsmessung der App-Erkennungsqualitaet gegen Netifyd im Parallelbetrieb.
- Echter OpenWrt-SDK-/IPK-Build, Installation und NSS/PPE-Hardwareabnahme.
- Vollstaendige funktionale 1:1-Paritaet des Gesamtsystems.
