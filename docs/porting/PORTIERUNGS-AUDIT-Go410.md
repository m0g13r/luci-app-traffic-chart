# Portierungs-Audit Go410

## Umfang

Go410 korrigiert ausschließlich die Netify-Protokollnamen, die für Soft-
Dissector-Metadaten und Netify-Flow-Events aus `protocol_id` aufgelöst werden.
Die vorherige statische Fallback-Tabelle hatte an vielen Stellen falsche
Zuordnungen (u. a. Postgres für ID 114, MySQL für ID 115 und Riot Games für ID
226). Diese Namen konnten UI-Metadaten verfälschen.

Die neue Tabelle enthält nur IDs, die im veröffentlichten Protokollkatalog
vorkommen und noch nicht in `netifyProtocolInfoByID` enthalten sind. IDs, die
weder in der Registry noch im Katalog vorkommen, werden nicht mehr mit einem
unbelegten Namen versehen.

## Kontrollierte Pfade

- `netifySoftProtocolDisplayName`: native Registry zuerst, dann verifizierter
  Katalog-Fallback, andernfalls leer.
- `labelengine.go`: Protokoll- und Master-Protokollnamen aus Soft-Dissector-
  Metadaten werden durch dieselbe Auflösung erzeugt.
- `netify_flow_event.go`: Netify Flow Events verwenden dieselbe Displayname-
  Auflösung, falls aus dem Flow keine bereits aufgelöste DPI-Bezeichnung
  vorliegt.
- `ndpi_compat.go`: nDPI XDMCP bleibt der interne Detektor, Netify-ID 15 wird
  als `X-Windows Display` ausgegeben; Legacy-Policy-Alias bleibt verfügbar.

## Neue Tests

- `TestGo410SoftProtocolDisplayNamesMatchPublishedCatalog`
- `TestGo410UnknownOrUnlistedIDsAreNotAssignedLegacyNames`
- `TestGo410FallbackDoesNotShadowNativeRegistry`
- `TestGo410XWindowsDisplayCatalogLabelAndLegacyAlias`
- Bestehender Soft-Dissector-Test prüft nun, dass ID 225 keinen Fantasienamen
  `EPICGAMES` mehr erhält.

## Vorherige Go409-Komplettsuite

Nach der BusyBox-Paritätskorrektur lief `go test ./... -count=1` vollständig
mit Exit-Code 0 durch:

- `cmd/trafficchartd`: bestanden
- `internal/traffic`: bestanden, ca. 171 Sekunden
- `internal/traffic/libinjection`: bestanden

Der Host-Test für die CR-Feldtrenner-Differenz berücksichtigt BusyBox 1.37.0;
der OpenWrt-24.10-Zielvertrag für BusyBox 1.36.1 wird zusätzlich mit einem
festen Go-Regressionstest geprüft. Die vollständige Go410-Testsuite nach
Einbindung der Katalogkorrekturen lief mit Exit-Code 0 durch:

- `cmd/trafficchartd`: bestanden
- `internal/traffic`: bestanden, 196,353 Sekunden
- `internal/traffic/libinjection`: bestanden

Weitere Go410-Prüfungen:

- `go build ./...`: bestanden
- `go vet ./...`: bestanden
- `CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build ./cmd/trafficchartd`:
  bestanden; erzeugtes Ergebnis ist ein statisch gelinktes 32-Bit-ARM-EABI5-
  Binary
- `go/scripts/verify-openwrt-package.sh`: bestanden
- `go/scripts/verify-openwrt-dependencies.sh`: bestanden

## Noch offen

- Echter OpenWrt-SDK-/IPK-Build im SDK der Zielrelease.
- Privilegierter AF_PACKET-Live-Capture auf dem Router.
- Hardwareprüfung auf dem R7800 einschließlich NSS-/QoS-/Kernelintegration.
- Versionsspezifischer API-Katalogabgleich, insbesondere bei abweichenden
  Netify-Agent-Releases.
- Vollständige nDPI-/Netify-Agent-Parität.
