# Go234 – Seed-Differentialtests deterministisch synchronisiert

## Gefundener Fehler

Die BusyBox-Referenztests ersetzten bei kontrollierter Uptime den AWK-Poll-
Sleep durch `sleep 0.2`, um die reale Laufzeit zu verkürzen. Die bisherige
Synchronisation suchte anschließend im Prozessgruppenbaum nach einem Prozess
namens `sleep`. Das war nicht eindeutig: `trafficchart-common::tc_mem_watch()`
startet unabhängig davon ebenfalls `sleep "$sec"` (standardmäßig 30 Sekunden)
in derselben Prozessgruppe. Der Harness konnte deshalb den Memory-Watcher mit
dem Poll-Sleep verwechseln und die künstliche Uptime samt Conntrack-Snapshot
vor Abschluss des Polls weiterschalten. Das verursachte falsche Unterschiede
wie `load.interval=2` gegenüber `1` und machte die langen Differentialläufe
instabil.

## Korrektur

- Der Test-Harness ersetzt weiterhin ausschließlich in seiner temporären
  Kopie des Shell-Aggregators den realen Poll-Sleep. Der unveränderte
  Produktiv-Originalcode und die fachliche Zeitachse bleiben unangetastet.
- Das PATH-aufgelöste BusyBox-`sleep` wird im Fixture durch einen transparenten
  Wrapper ersetzt. Nur der eindeutige Aufruf `sleep 0.2` schreibt eine
  Poll-Synchronisationsmarke; andere Aufrufe wie `sleep 30` werden unverändert
  an BusyBox weitergereicht und können die Marke nicht auslösen.
- Der Harness wartet nach dem neuen `classes.json`-Snapshot auf diese Marke,
  konsumiert sie und aktualisiert erst danach `/proc/uptime`-Fixture und
  Conntrack-Snapshot für den nächsten Poll.
- Die vorherige `/proc`-Prozesssuche entfällt. Alle Seeds, Varianten,
  Vergleichsfelder und Assertions bleiben erhalten; es werden keine Tests
  übersprungen.

## Verifikation

- `go test ./... -count=1`: **bestanden**, Exitcode 0; internes Traffic-Paket
  185,626 Sekunden, kein Timeout und keine fehlgeschlagene Assertion.
- Hold/Gone-Grace-Differentialtests: alle 9 Varianten bestanden.
- Late-Label-Differentialtests: alle 7 Varianten bestanden.
- Netify-Label-/`APP_MAX`-Differentialtests: alle 4 Seeds bestanden.
- Sechs gezielte History-/Persistenzregressionen mit `-race`: bestanden.
- `go vet ./...` und `go build ./...`: bestanden.
- `make verify-layout`, `bash -n` für das Init-Skript sowie `node --check`
  für beide LuCI-JavaScript-Dateien: bestanden.
- OpenWrt-Install-Staging in ein separates `DESTDIR`: bestanden.

Ein vollständiger Race-Lauf der gesamten Suite sowie Tests auf realer
OpenWrt-/NSS-/PPE-Hardware sind nicht abgenommen. Der erfolgreiche vollständige
Go-Testlauf belegt die getesteten Funktionen, ersetzt aber keine vollständige
Hardware- und Gesamtsystem-Paritätsabnahme.
