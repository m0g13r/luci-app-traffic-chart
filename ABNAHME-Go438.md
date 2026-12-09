# Go438 – Abnahmeprotokoll

## Ergebnis

Go438 ersetzt die separate kanonische Netlink-Payload-Allokation je Cacheeintrag
durch gemeinsam genutzte unveränderliche Blöcke. Große Einzelpayloads bleiben
verlustfrei über exakt dimensionierte Byte-Speicherung erhalten. Keine Änderung
an öffentlicher `Flow`-Struktur, NAT-/Reply-Semantik, DPI-Regeln oder
Aggregator-Schnittstellen.

## Speicher- und Allokationsbenchmark

Linux/amd64; `BenchmarkConntrackCanonicalPayloadStorage1000Entries`, 3 Läufe
mit `-benchtime=500ms`:

| Variante | Median ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| Referenz: Ein Slice je Payload | 182.084 | 224.000 | 1.000 |
| Shared 4-KiB-Blöcke | 172.347 | 218.784 | 106 |

Allokationen: -89,4 %. Angeforderte Bytes: -2,3 %. Der Median dieses isolierten
Speicherbenchmarks ist rund 5,3 % niedriger; daraus wird kein pauschaler
CPU-Gewinn für den gesamten Conntrack-Lese-/Pollpfad abgeleitet.

## Tests

| Prüfung | Ergebnis |
|---|---|
| Payload-Blöcke teilen mehrere unveränderte Datensätze | Bestanden |
| Exakte Bytefolge bei Block-/Offset-Referenzen | Bestanden |
| Oversize-Payload in exakter Einzelallokation | Bestanden |
| Digest-Kollision führt zu echtem Decode, kein False Hit | Bestanden |
| Timeout-only Änderung bleibt aus kanonischer Identität ausgeschlossen | Bestanden |
| NAT-/asymmetrische Reply-Tuples bleiben erhalten | Bestanden |
| Abgebrochener Dump committet keine Teilgeneration | Bestandteil der Vollsuite; bestanden |
| Vollständige Go-Suite | 4.554 PASS, 6 SKIP, 0 FAIL; Exitcode 0 |
| `go build -p=1 ./...` | Bestanden |
| `go vet -p=1 ./...` | Bestanden |
| OpenWrt-Rezeptprüfung | Bestanden |
| OpenWrt-Dependency-Prüfung | Bestanden |
| SDK-Wrapper-Mock | Bestanden; Mock-IPKs für `mipsel_24kc`, kein R7800-IPK |
| Package-Build-Mock | Bestanden; Legacy- und versionierter Host-Go-Pfad, kein IPK erzeugt |

## Zielplattform und offene Geräteabnahme

Zielprofil: Netgear R7800, OpenWrt 24.10.6, `ipq806x/generic`, Qualcomm
IPQ8065 / Cortex-A15, ABI `arm_cortex-a15_neon-vfpv4`. Paketversion: **438**.
ARMv7-Cross-Build (`GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0`): bestanden;
ELF32 ARM EABI5, statisch gelinkt, 6.488.216 Byte, SHA-256 siehe
`bin/trafficchartd-go438-armv7.sha256`. Dieser Cross-Build ist kein SDK-/IPK-
oder Router-Live-Test. Ein echter SDK/IPK-Build und Live-Test sind nur mit dem
konkreten SDK und erreichbarem Zielgerät möglich.
