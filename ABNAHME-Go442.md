# Abnahmeprotokoll Go442

## Ergebnis

Go442 ist ein Mess- und Entscheidungsrelease für die Conntrack-Cache-
Doppelgeneration. Der Benchmark zeigt einen kleineren idle Slice-/Arena-
Footprint beim Verwerfen der Spare-Generation, aber eine stark erhöhte
Allokationsrate und Dump-Laufzeit. Daher wurde keine Produktionsänderung an
der Double-Buffer-Strategie vorgenommen.

## Go-Tests und statische Prüfung

- Vollständige Suite: **4.559 PASS, 6 SKIP, 0 FAIL**, Exitcode 0.
  - `traffic-chart-go/cmd/trafficchartd`: 27 PASS
  - `traffic-chart-go/internal/traffic`: 4.532 PASS, 6 SKIP
- `go build -p=1 ./...`: bestanden.
- `go vet -p=1 ./...`: bestanden.
- Benchmark `BenchmarkConntrackSnapshotStableCacheRetention`, 3 Läufe mit
  500 ms Benchmarkzeit: bestanden; alle Rohwerte in
  `BENCHMARK-Go442-DOUBLE-CACHE.md`.

Ausführungsumgebung für Tests/Benchmark: Linux/amd64, Go 1.23.2,
Intel Xeon Platinum 8370C. `GOTOOLCHAIN=local`, `GOPROXY=off`, `GOSUMDB=off`,
`GOMAXPROCS=4`.

## OpenWrt-Prüfungen

- `scripts/verify-openwrt-package.sh`: bestanden; Paketversion 442.
- `scripts/verify-openwrt-dependencies.sh`: bestanden.
- `scripts/test-openwrt-sdk-script.sh`: bestanden. Der Test erzeugt IPK-Artefakte
  in einer simulierten SDK-Umgebung; dies ist kein realer R7800 SDK-Build.
- `scripts/test-openwrt-package-build.sh`: bestanden für Legacy-Host-Go
  (GOARCH=amd64) und versionierten Host-Go (GOARCH=arm, GOARM=5). Dieser
  Build-Mock erzeugt kein echtes IPK.

## ARMv7-Binary

`bin/trafficchartd-go442-armv7` wurde mit `CGO_ENABLED=0`, `GOOS=linux`,
`GOARCH=arm`, `GOARM=7` gebaut. `file` identifiziert es als statisch gelinktes
32-bit ARM EABI5 ELF, stripped. Die Prüfsumme ist in
`bin/trafficchartd-go442-armv7.sha256` festgehalten und wurde mit
`sha256sum -c` geprüft.

## Nicht ausgeführt

Kein echter OpenWrt-R7800-SDK-/IPK-Build und kein Live-Test auf einem Router.
Die Benchmark-Metrik `retained-array-B` zählt Slice-Backing-Arrays und
Payload-Arenen, nicht Go-Map-Buckets, Prozess-RSS oder den physischen
Router-Speicher.

## Umfang

Go442 ändert keinen Produktionscode. Öffentliche `Flow`-Felder,
Conntrack-Parsing, NAT-/Reply-Semantik, DPI-Regeln, Aggregator-Verhalten und
persistierte Formate bleiben unverändert. Die Produktions-Doppelgeneration
und ihre Commit-/Rollback-Semantik aus Go441 bleiben in Kraft.
