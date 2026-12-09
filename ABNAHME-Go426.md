# Go426 – Abnahme

## Implementiert

- `history_1d.json`: Tages-Buckets behalten bis zu 64 reguläre Apps und Ziele (jeweils bis zu 8 Warn-Kandidaten zusätzlich) sowie 32 reguläre Geräte plus bis zu 8 Warn-Geräte.
- `history.json` (5m) und `history_1h.json` behalten ihre bisherigen Top-K-Grenzen.
- Die History-Struktur und LuCI-RPC-Schnittstelle bleiben rückwärtskompatibel; alte `(other)`-Summen bleiben wie gespeichert erhalten und werden nicht erfunden aufgeteilt. Die tägliche Top-K-Erweiterung ist eine bewusste Verhaltensverbesserung gegenüber der Original-Shell, deren Top-K-Grenzen auf allen Stufen identisch waren.
- Ein Qdisc-Netlink-Snapshot pro TC-Messzyklus dient allen abgefragten Geräten; Interface-Indizes werden aus einer pro Dump geladenen Sysfs-Zuordnung aufgelöst.
- Release-/OpenWrt-Paketversion, `VERSION` und Capture-Build-Kennung sind auf Go426 angehoben.

## Lokal bestanden

- Gezielte Tests: tägliche Kandidatenmenge, unveränderte Stunden-/5-Minuten-Grenzen, unabhängige History-Tiers sowie Qdisc-Snapshot-Filterung und Sysfs-Indexauflösung.
- `go build ./...`.
- `go vet ./...`.
- `go/scripts/verify-openwrt-package.sh`.
- `go/scripts/verify-openwrt-dependencies.sh`.
- `go/scripts/test-openwrt-sdk-script.sh` (SDK-Wrapper-Mocktest).
- ARMv7 EABI5, statisch und CGO-frei: `bin/trafficchartd-go426-armv7`.

ARMv7-SHA-256: `f485da1aefa77153045bb59c2233871fd482cbcb2ee8170bd8ecac997a26f454`.

## Nicht als bestanden ausgewiesen

- Compile-only-Lauf aller Testpakete (`go test -p=1 ./... -run '^$'`) überschritt das äußere Zeitlimit; die gezielten History- und TC/Qdisc-Testgruppen liefen separat erfolgreich.
- `test-openwrt-package-build.sh`-Mocklauf: der AMD64-Compile-Schritt wurde erreicht; der Lauf überschritt während des nachfolgenden ARM-Compile-Schritts das äußere Zeitlimit. Kein vollständiger Mock-Paketbuild-PASS.

- Vollständige `go test ./...`-Suite: nicht vollständig durchgelaufen.
- Echter OpenWrt-SDK-/IPK-Build.
- Live-Abnahme der Qdisc-Snapshot-Abfrage auf OpenWrt.
- Live-Validierung der Jahresansicht mit neu geschriebenen Tages-Buckets auf dem D4-Router.

## Wichtig für bestehende History

Bereits archivierte `history_1d.json`-Zeilen enthalten nur die zuvor gespeicherten Top-K-Einträge und `(other)`. Diese Summen sind nicht rekonstruierbar. Go426 verbessert alle Tages-Buckets ab dem nächsten Tagesabschluss. Nach ungefähr einem Jahr ist dadurch die gesamte Jahresansicht aus Go426-Tagesdaten aufgebaut; eine manuelle Löschung der History ist nicht nötig.
