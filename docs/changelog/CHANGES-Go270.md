# Go270 – native DPI für MySQL, PostgreSQL und Redis

## Umsetzung

- Ergänzung eigenständiger TCP-Parser für MySQL, PostgreSQL und Redis.
- MySQL validiert das TCP-Paketframing (3-Byte-Payloadlänge und Sequence-ID),
  das Protocol-10-Server-Greeting sowie den Protocol-4.1-Handshake-Response-
  Rahmen einschließlich reserviertem Nullbereich und Username-Terminierung.
- PostgreSQL validiert Protocol-3.0-Startupparameter sowie SSLRequest,
  GSSENCRequest und CancelRequest. Zusätzlich werden Query-, Authentication-,
  ReadyForQuery-, ParameterStatus- und Error/Notice-Frames anhand Länge und
  Nachrichtentyp geprüft.
- Redis validiert RESP-Array-/Bulk-String-Framing, eine erlaubte Befehlsfamilie
  und Mindestargumentzahlen. Inline-Kommandos und Serverantworten werden nicht
  als positive DPI-Signatur verwendet.
- TCP-Kandidaten für MySQL/3306, PostgreSQL/5432 und Redis/6379 werden im
  IPv4-/IPv6-AF_PACKET-BPF zugelassen; Go muss die Nutzdaten weiterhin prüfen.
- Datenbanknamen werden in der Port-Fallback-Tabelle für conntrack-basierte
  App-Anzeigen ergänzt. Die konkrete native-DPI-Quelle wird weiterhin nur nach
  erfolgreicher Protokollvalidierung publiziert.
- Bestehende Quellenpriorität, Conntrack-Zähler, Traffic-Aggregation,
  `native_dpi_map`-ABI und optionale Netify-Anbindung bleiben unverändert.

## Grenzen

- PostgreSQL: kein SQL-Parser, kein vollständiger Parser sämtlicher
  Frontend-/Backend-Nachrichten und keine Query-Semantik.
- MySQL: kein vollständiger Parser aller Kommandos, Auth-Plugins,
  Kompressionsmodi oder TLS-Inhalte; klassifiziert wird anhand des Handshake-
  und Paketrahmens.
- Redis: RESP-Array von Bulk-Strings mit bekannter Befehlsfamilie; keine
  vollständige RESP3-Typ-/Push-/Attributauswertung und keine Befehlssyntax-
  oder Schlüsselsemantik.
- Kandidaten sind auf TCP/3306, TCP/5432 und TCP/6379 begrenzt. Abweichende
  Ports werden nicht dynamisch gelernt.
- Vollständige Testsuite, echter OpenWrt-SDK/IPK-Build, Routerinstallation,
  Service-Lifecycle und NSS/PPE-Hardwareabnahme bleiben eigenständige Gates.
  Vollständige funktionale 1:1-Parität bleibt verbindliches Ziel.

## Regressionstests

- Positive und negative Parserfälle für PostgreSQL Startup-/SSL-/Query-/Auth-,
  ParameterStatus-, ErrorResponse- und ReadyForQuery-Frames; MySQL Protocol-10
  Greeting und Protocol-4.1-HandshakeResponse; Redis RESP-Bulk-Arrays inklusive
  mehrstelliger Elementlängen und variabler Kanalargumente.
- Negative Fälle für falsche Längen, ungültige PostgreSQL-Parameter und
  Nachrichtencodes, ungültige MySQL-Sequence-/Filler-Felder sowie Redis-
  Befehle mit ungültigem Bulk-Framing oder zu wenigen Argumenten.
- Klassifizierung auf den korrekten TCP-Ports, segmentierte PostgreSQL-
  Startup-Reassembly und Ablehnung von Payloads auf nicht konfigurierten Ports.
- IPv4-/IPv6-BPF-Kandidatentests für die drei Datenbankports.

## Verifikation in dieser Arbeitsumgebung

- Gezielte native-DPI-/Capture-BPF-Gruppe (`go test ./internal/traffic
  -run 'TestNativeDPI|TestNativeCaptureBPF' -count=1`): PASS.
- Dieselbe Gruppe einschließlich Datenbank-Fallback-Regressionen mit `-race`:
  PASS.
- Testkompilierung aller Pakete (`go test ./... -run '^$' -count=1`): PASS.
- `go vet ./...`, `go build ./...` und `go mod verify`: PASS.
- Statische Linux-Cross-Builds: AMD64, ARM64, ARMv7 (`GOARM=7`) und
  MIPSLE (`GOMIPS=softfloat`): PASS.
- OpenWrt-Rezept-/Layoutprüfung, Legacy-Go-, versionierte-Go- und
  R7800-ARMv7-Build-Mocks: PASS. Der Mock erzeugt ausdrücklich kein IPK.
- R7800-SDK-Helfermock (Feed-Pins, SDK-Zielprüfung, IPK-Erkennung,
  Bereinigung/Wiederherstellung): PASS.
- Shell-Syntax aller Skripte und LuCI-JavaScript-Syntax: PASS.
- Vollständiger Lauf `go test ./... -count=1`: nach 300 Sekunden abgebrochen;
  `cmd/trafficchartd` meldete PASS, die vollständige `internal/traffic`-Suite
  wurde nicht abgeschlossen und wird deshalb nicht als bestanden gewertet.
- Echter OpenWrt-SDK/IPK-Build, Routerinstallation, Service-Lifecycle und
  NSS/PPE-Hardwareabnahme bleiben offen.
