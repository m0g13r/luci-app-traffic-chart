# Validierung – Go405 CPU-Hotpath-Follow-up v2

Stand: 03.12.2026

| Prüfung | Ergebnis |
|---|---|
| `go build ./...` | bestanden |
| `go vet ./...` | bestanden |
| `go test ./... -run '^$' -count=1` | bestanden; Tests aller Pakete kompilieren |
| `go test ./internal/traffic -run '^TestNativeDPI' -count=1` | bestanden |
| DNS-Tests `^TestDNS` | bestanden |
| SNI-Tests `^TestSNI` | bestanden |
| TLS-Tests `^TestNDPITLS` | bestanden |
| GTP-, CaptureMetadataStore- und DPIEngineRegistry-Testgruppen | bestanden |
| Neue Endpoint-Comparator-/Flow-Key-Regressionstests | bestanden |
| ARMv7 statischer Cross-Build mit gehärteter libinjection-Abhängigkeit | bestanden |
| Vollständiger `go test ./internal/traffic -count=1`-Lauf | nicht abgeschlossen; Zeitlimit überschritten |
| OpenWrt SDK/IPK-Build | nicht ausgeführt |
| Live-AF_PACKET-/R7800-CPU-A/B-Messung | offen |

## Binärdatei

`trafficchartd-go405-cpu-followup-v2-armv7`

SHA-256: `60b52b72ee20c38bcb51dc6ef9cf9866d954e6c896c7b0a29033b289a717c205`

## Interpretation

Die korrigierten Mikrobenchmarks betreffen bereits klassifizierte aktive Flows. Die v2-Änderung entfernt die IPv6-Adressformatierung aus dem internen Endpoint-Comparator. Im gemessenen `nativeDPIReader.processPacket`-Fall sinkt die Laufzeit gegenüber dem vorherigen CPU-Hotpath-Kandidaten um rund 89 % für IPv4 und rund 98 % für IPv6; die Heap-Allokationen betragen null. Diese Werte messen nicht die gesamte CPU-Auslastung des Netgear R7800. Dafür ist der Vorher-/Nachher-Lauf auf dem Zielgerät erforderlich.
