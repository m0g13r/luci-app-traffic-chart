# Go226 – Persistenz-Helper im Test-Binary dispatchen

## Ursache

`TestAggregatorSeedPersistenceRestoreMatchesShippedTrafficchartAggUnderBusyBox`
laeuft innerhalb des Pakets `internal/traffic`. `runPersistHelperProcess()`
verwendet im Produktivbetrieb `os.Executable()` als `trafficchartd`-Helper.
Unter `go test` zeigt `os.Executable()` jedoch auf das Test-Binary. Dieses
startete ohne Dispatch die gesamte Testsuite als Kindprozess; nach dem
konfigurierten Helper-Timeout wurde das Persistenzziel als fehlerhaft
klassifiziert und die Restore-Archive blieben leer.

## Aenderung

`internal/traffic/testmain_test.go` dispatcht beim Kindprozess-Aufruf
`persist ...` an `RunHelper("persist", ...)`. Der Helper wird damit weiterhin
in einem getrennten Prozess ausgefuehrt und benutzt dieselbe produktive
`RunPersist`-Implementierung. Die Produktionslogik und der Timeout-Pfad
wurden nicht abgeschwaecht oder umgangen.

## Verifikation

- Alle sechs im Go225-Protokoll als rot aufgefuehrten Tests: bestanden.
- `TestIPv6LANPrefixSeedPatternMatchesShippedHelperUnderBusyBox` (120 Seeds): bestanden.
- `go vet ./...`: bestanden.
- `go build ./...`: bestanden.
- `make verify-layout`: bestanden nach Wiederherstellung der im ZIP gespeicherten
  Executable-Bits beim Entpacken.
- `node --check` fuer beide LuCI-JavaScript-Dateien: bestanden.
- Die vollstaendige Laufzeittestsuite wurde nicht abgeschlossen; ein kurzer
  Vollpaketlauf ueberschritt das aeussere Zeitlimit. Volle 1:1-Systemparitaet
  und reale OpenWrt-/NSS-/PPE-Hardwareparitaet sind nicht nachgewiesen.
