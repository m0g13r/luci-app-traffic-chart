# Abnahme Go422 – Router-CPU-Profil

## Änderungen

- Nur auf `SIGUSR2` beginnt `runtime/pprof` eine 30-Sekunden-CPU-Aufnahme.
- Das Profil umfasst alle Goroutinen des integrierten Daemons (Capture/DPI/SNI/QUIC und Aggregation).
- Ausgabe: `/tmp/trafficchartd-cpu.pprof`, Dateimodus 0600.
- Standardbetrieb führt kein CPU-Sampling aus.
- App-only-DPI und Go421-BPF-Fix bleiben unverändert.

## Router-Messung

Gemeldeter Go421-Lauf unter normalem Traffic:

| Messwert | Ergebnis |
|---|---:|
| `trafficchartd` | 28,23 % eines CPU-Kerns |
| Gesamtsystem | 31,98 % CPU-Auslastung |
| Optimierter BPF-Filter | 650 Instruktionen / 5.200 Byte, auf `br-lan` angehängt |
| `optmem_max` | 65.536 |
| IP-only-Fallback bei den Go421-Starts | Nein, zwei erfolgreiche Attach-Meldungen |

Ein Go420-/Original-Vorherwert unter identischem Traffic liegt nicht vor. Die 28,23 % lassen sich deshalb noch nicht als Verbesserung oder Verschlechterung gegenüber dem Original interpretieren.

## Lokale Prüfung

- `go test ./cmd/trafficchartd -run '^$' -count=1`: bestanden (Paketkompilierung)
- `go test ./... -run '^$' -count=1`: bestanden (alle Testpakete kompilieren)
- `go build ./...`: bestanden
- `go vet ./...`: bestanden
- `go mod verify`: bestanden
- `make verify-openwrt-package verify-openwrt-dependencies`: bestanden
- statischer Linux/ARMv7-EABI5-Cross-Build: bestanden
- vollständige Go-Test-Suite: nicht ausgeführt; wird nicht als bestanden behauptet
- echter OpenWrt-SDK/IPK-Build: nicht ausgeführt

## Nächster Messschritt

Auf dem Router `kill -USR2 $(pidof trafficchartd)` ausführen, 35 Sekunden warten, `/tmp/trafficchartd-cpu.pprof` sichern und mit `go tool pprof -top` auswerten. Erst danach wird die nächste Hotpath-Änderung vorgenommen.
