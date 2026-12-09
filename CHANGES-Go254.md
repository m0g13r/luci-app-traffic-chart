# Go254 – NSS-WAN-Status wie jsonfilter bei nicht-stringförmigen Feldern

Go254 setzt die Go253-Korrektur des NSS-SQM-WAN-Ready-Checks fort. Das
Shell-Original fragt `ipv4-address[0].address` und `ipv6-address[0].address`
separat mit `jsonfilter` ab; es dekodiert nicht das gesamte Statusobjekt in ein
streng typisiertes Go-Struct.

## Portierte Semantik

- Das `up`-Feld ist kein Typ-Gate für die Adressabfrage. Ein fehlender Wert oder
  ein Wert mit unerwartetem JSON-Typ darf das Lesen der Adressfelder nicht
  verhindern.
- `address` wird als roher JSON-Wert entgegengenommen. JSON-Strings werden
  dekodiert; andere nicht-null JSON-Werte (einschließlich `false`) werden als
  JSON-Textresultat behandelt. `null` und fehlende Werte erzeugen keine Ausgabe.
- IPv4- und IPv6-Adresslisten werden unabhängig dekodiert. Ein falsch typisiertes
  IPv4-Feld verhindert damit nicht mehr die separate IPv6-Abfrage und umgekehrt.
- Ein fehlender oder `null`-`address`-Wert liefert keinen Text. Die
  Shell-Command-Substitution entfernt weiterhin alle abschließenden LF-Zeichen;
  andere Whitespace-Zeichen bleiben erhalten.
- Die Go-Readiness-Entscheidung bleibt auf das erste Arrayelement jeder
  Adressfamilie beschränkt. IPv4 **oder** IPv6 genügt; `up` ist kein zusätzlicher
  Gatekeeper.

## Differential- und Regressionstests

- `TestNSSNetworkStatusReadinessMatchesShippedShellFirstAddressQueries` führt
  weiterhin die unveränderte `check_wan()`-Funktion aus
  `traffic-chart_original/nss-trafficchart.qos` unter BusyBox-ash aus. Der
  `jsonfilter`-Kompatibilitätsstub prüft zusätzlich einen nicht-booleanen
  `up`-Wert, numerische und boolesche `address`-Werte sowie nicht als Array
  typisierte Familienfelder.
- `TestNSSNetworkStatusReadinessMatchesShellFirstAddressChecks` prüft dieselben
  Typgrenzen direkt zusammen mit den Go253-Fällen: erste Arrayeinträge,
  Whitespace, CR, LF, `up=false`, `null`/fehlende Werte und nicht-Array-Felder.
- `TestParseNSSNetworkStatusRecognizesEitherAddressFamily` und die vorhandenen
  PPPoE-/Logical-Interface-Tests bleiben bestehen.

## Verifikation

Nach der letzten Parser-Verfeinerung wurden folgende Prüfungen erfolgreich
wiederholt:

- `go test ./internal/traffic -run 'NSS' -count=1 -timeout=90s`: PASS.
- `go test -race ./internal/traffic -run 'NSS' -count=1 -timeout=90s`: PASS.
- `go test ./... -run '^$' -count=1 -timeout=90s`: PASS (alle Pakete
  kompilieren; es werden dabei absichtlich keine Tests ausgeführt).
- `go vet ./...` und `go build ./...`: PASS.
- Statische CGO-freie Cross-Builds: amd64, arm64, ARMv7 (`GOARM=7`) und
  MIPSLE/softfloat: PASS.
- `make verify-layout` und `make test-r7800-sdk-script`: PASS.
- Shell-Syntax (POSIX-sh und BusyBox-ash) sowie `node --check` für beide
  LuCI-JavaScript-Dateien: PASS.

Der OpenWrt-Paket-Build-Mock lief nach dem Go254-Versionssprung zunächst für
Legacy-, versionierte und R7800-ARMv7-Toolchainlayouts erfolgreich. Eine
Wiederholung nach der letzten Parser-Verfeinerung wurde vom äußeren
240-Sekunden-Limit während des kalten ersten Legacy-Builds beendet; für genau
diesen abschließenden Lauf liegt deshalb kein vollständiges Ergebnis vor.
Der Mock wird nicht als nach dem letzten Code-Stand erneut bestanden gewertet.

Die vollständige `go test ./...`-Suite und der vollständige Race-Gesamtlauf
wurden für Go254 nicht vollständig abgeschlossen bzw. nicht erneut ausgeführt.

## Weiterhin offen

- Vollständige Projekttestsuite und vollständiger Race-Gesamtlauf für diesen
  Versionsstand.
- Echter OpenWrt-24.10.6-SDK-/IPK-Build und Installation auf dem R7800.
- Live-Abnahme der DNS-FIB-/REDIRECT-Funktion sowie Qualcomm-NSS/PPE auf
  Zielhardware.
- Projektweite Lizenzklärung und vollständige funktionale 1:1-Parität des
  Gesamtsystems.
