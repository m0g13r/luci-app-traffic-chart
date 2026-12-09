# Go388 – Erster echter Build-/Testlauf und Regressionskorrekturen

Go388 ist kein Funktionsschritt, sondern die erste Abnahme des Stands Go387
mit echtem Compiler und Testlauf (Go 1.22.2, linux/amd64, BusyBox 1.36.1).

## Ergebnis

Referenz-BusyBox: `go/scripts/build-test-busybox.sh` (1.36.1, ohne
prefer-applets), vorangestellt im PATH. Das Ubuntu-`busybox-static` löst
`wget`/`timeout`/`nslookup` auch bei leerem PATH als Applet auf und
verfälscht die Shell-Paritätstests.

- `go build ./...`, `go vet ./...`, `gofmt -l`: fehlerfrei.
- `go test ./...`: alle drei Pakete grün (Go 1.22.2, linux/amd64).
- `go test -race ./...`: keine Data Races.

## Korrigiert

- `runtimeMapFiles("all")` enthielt `gtp.map` seit Go383, aber keine Gruppe;
  `vlan.map` (Go384) und `capture_mac.map` (Go386/387) fehlten ganz und wurden
  beim Deaktivieren des Dienstes nicht aufgeräumt. Neue Gruppe `capture`,
  `all` ergänzt. Test `TestRuntimeMapGroupsAreDisjoint` deckt sie ab.
- `TestNativeDPIReaderUsesConfiguredMapPath`: Test war seit Go383 veraltet
  (der Reader läuft bewusst auch ohne Apps für den GTP-Sidecar). Prüft jetzt
  Sidecar-only-Reader ohne DPI-Map-Pfad.
- `TestNativeDPIMaxDetectionPacketsIsPerBidirectionalFlow`: Port 51820 ist seit
  Go385 ein bekannter Dienstport (WireGuard) und wird beim Give-up korrekt
  geraten. Der Test nutzt jetzt einen unbekannten Port (40001).

- `TestRPCMutationMethodsEndToEndMatchesUnmodifiedShell`: las das Log des
  losgelösten Updaters direkt nach dem Start-Marker (Flake unter `-race`).
  Der Test pollt jetzt bis zu 5 s.

Weiterhin nicht ausgeführt: OpenWrt-SDK-/IPK-Build, privilegierter Live-Capture,
Router-/NSS-Hardwaretests. Keine vollständige nDPI-/Netify-Parität.
