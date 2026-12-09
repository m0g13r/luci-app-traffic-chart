# Go425 – Abnahme

## Implementiert

- Allocation-light History-Validator für das gespeicherte kompakte Row-Format; doppelter Schlüssel bzw. mehr als 512 Map-Einträge führen auf den bisherigen JSON-Kompatibilitätspfad zurück.
- Direkte Extraktion des führenden History-Zeitstempels.
- Einmalige `ifindex`-Zuordnung aus `/sys/class/net`; gecachter Fallback für fehlende sysfs-Einträge.
- OpenWrt-Quellversion, Paketversion und Capture-Build-Kennung auf Go425 angehoben.

## Lokal bestanden

- History-/Persistenz-/History-Wallclock-Regressionen.
- Netlink-Adressformatierung und sysfs-Indexzuordnung.
- `go test -p=1 ./... -run '^$' -count=1 -timeout=120s` (Compile-only aller Testpakete).
- `go build -p=1 ./...`.
- `go vet -p=1 ./...`.
- `./go/scripts/verify-openwrt-package.sh`.
- Linux ARMv7 (`GOARM=7`), CGO-frei und statisch; ELF32 ARM EABI5.
- Mikrobenchmark Fast-Validator: 40,4 µs/op, 0 allocs/op; Legacy-Validator: 1,62 ms/op, 4.644 allocs/op.

## Nicht als bestanden ausgewiesen

- Vollständige `go test -p=1 ./...`-Suite: Lauf überschritt das äußere Zeitlimit, bevor `internal/traffic` abgeschlossen war.
- Echter OpenWrt-SDK-/IPK-Build.
- Installation und Live-Abnahme auf dem D4-Router.
- Go425-Router-CPU-Vergleich und neues Routerprofil.
- Vollständige Netify-Agent-/nDPI-Parität.

## ARMv7-Artefakt

- `bin/trafficchartd-go425-armv7`
- SHA-256 wird in `bin/trafficchartd-go425-armv7.sha256` mitgeliefert.
