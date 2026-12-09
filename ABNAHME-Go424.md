# Go424 – Abnahme

## Implementiert

- Capture-State-Fingerprint von jeder Sekunde auf 10-Sekunden-Intervall begrenzt.
- Interface-Adressen werden pro Fingerprint mit einem gemeinsamen Netlink-Snapshot gelesen und im Speicher den Interfaces zugeordnet.
- DNS-Expiry-Scan auf 5 Sekunden begrenzt.
- `dns.map` wird nur bei dirty state und frühestens nach 2 Sekunden neu geschrieben.
- `map_fexp`-Semantik für Restore und TTL-Refreshes abgebildet; die 30-Sekunden-Schwelle wird berücksichtigt.
- `dns.old` prüft die 60-Sekunden-Cadence vor dem vollständigen Entry-Walk.
- O(1)-Fast-Path für konsistente DNS-AWK-Order-Maps; read-only Flushes verwenden `Range()` statt einer Schlüsselkopie.

## Lokal bestanden

- Vollständige DNS-Testgruppe: `go test -p=1 ./internal/traffic -run '^TestDNS' -count=1 -timeout=240s`.
- Gezielte Capture-Fingerprint-/Interface-Snapshot-Regressionen.
- `go build -p=1 ./...`.
- `go vet -p=1 ./...`.
- Compile-only aller Testpakete: `go test -p=1 ./... -run '^$' -count=1 -timeout=120s`.
- OpenWrt-Paket- und Dependency-Verifier.
- Statischer Linux/ARMv7-EABI5-Cross-Build mit `CGO_ENABLED=0`.

## Artefakt

- `bin/trafficchartd-go424-armv7`
- SHA-256: `06bb4d7fbce9d151dcce20249f63ac80cd6d2d335d4f629c2e09530a778e318a`

## Noch nicht abgenommen

- Vollständiger Lauf aller Go-Tests (nicht nur DNS-Testgruppe und Compile-only).
- Echter OpenWrt-SDK-/IPK-Build.
- Installation und Live-Abnahme auf dem D4-Router.
- CPU-Vergleich/Profil nach Go424. Die bisherige Go423-Messung lag bei 26,73 % eines CPU-Kerns; daraus lässt sich keine Go424-Ersparnis ableiten.
- Vollständige nDPI-/Netify-Agent-Parität.

Die Go424-Änderungen wurden aus dem Go423-Routerprofil abgeleitet. Sie drosseln periodische Topologie-/DNS-Verwaltungsarbeit, ändern aber keine App-, Protokoll-, DNS-, SNI- oder DPI-Erkennungsregeln. Der tatsächliche CPU-Gewinn muss nach Installation auf dem Router gemessen werden.
