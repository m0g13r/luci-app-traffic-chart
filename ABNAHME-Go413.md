# Go413 – Abnahmestatus

**Status: CPU-Testkandidat, keine vollständig hardwareabgenommene Release-Version.**

Go413 ergänzt den bisherigen Capture-/DPI-Optimierungsstand um einen
Conntrack-Snapshot-Cache und die Wiederverwendung des Flow-Puffers.

## Reproduzierbare lokale Ergebnisse

- 1.000 stabile synthetische Conntrack-Einträge: 2,30 ms → 0,61 ms pro Snapshot.
- Allokationen: 1.004 → 7.
- Zugewiesener Speicher: 550.775 B → 508 B.
- `go build ./...`, `go vet ./...`, gezielte Conntrack-/Ownership-Tests,
  ARMv7-Cross-Build und OpenWrt-Paket-/Abhängigkeitsprüfer: bestanden.

Die Benchmarks wurden auf Intel Xeon Platinum 8573C unter Linux gemessen.
Sie sagen nicht den Gesamt-CPU-Verbrauch auf dem R7800 voraus.

## Noch offen

- Vollständige Go-Testsuite für Go413 (Gesamtlauf im `internal/traffic`-Paket
  vor abschließendem Status vom Zeitlimit beendet).
- Echter OpenWrt-SDK-/IPK-Build.
- Live-Test auf dem Netgear R7800 einschließlich AF_PACKET, ctnetlink,
  NSS/QoS, Paketverlust, Temperatur und CPU-Auslastung.

Das ARMv7-Binary liegt unter `bin/trafficchartd-go413-armv7`.
