# Go437 – Abnahmeprotokoll

## Ergebnis

Go437 speichert den Conntrack-FASTPATH-Cache kompakter. Die öffentliche
`Flow`-Struktur, die Netlink-Dekodierung, NAT-Reply-Semantik, DPI-Erkennung und
Aggregator-Snapshot-Schnittstellen bleiben unverändert.

## Speicherlayout

Linux/amd64, aktueller Go-Compiler:

| Element | Größe |
|---|---:|
| `Flow` | 256 Byte |
| `conntrackCachedFlow` (Reverse-Tupel) | 200 Byte |
| `conntrackReplyTuple` (NAT-/asymmetrischer Override) | 38 Byte |
| NAT-Cache-Flow inkl. Override | 238 Byte |

Ergebnis: 56 Byte weniger je Reverse-Tupel-Cacheeintrag bzw. 18 Byte weniger
je NAT-/asymmetrischem Cacheeintrag. Dies betrifft die interne Cache-Flow-
Repräsentation, nicht die öffentliche `Flow`-Ausgabe oder den gesamten RSS.

## Regressionen

| Test | Ergebnis |
|---|---|
| Reverse-Tupel wird nicht redundant gespeichert | Bestanden |
| NAT-Reply bleibt nach Cache-Hit exakt erhalten | Bestanden |
| Cache-Flow round-tripped alle `Flow`-Felder | Bestanden |
| Reply-Override IPv4 / IPv6 / IPv4-mapped-IPv6 | Bestanden |
| Digest-Kollision NAT → Reverse → NAT verwendet denselben Slot | Bestanden |
| 20.000-Einträge-Grenze erzeugt keinen verwaisten NAT-Override | Bestanden |
| Dump-Timeout, Commit nur nach vollständigem Dump und `ReadInto`-Puffer | Bestanden |
| Bestehende Conntrack-/NAT-/FASTPATH-Regressionsgruppe | Bestanden |

## Build und Testläufe

| Prüfung | Ergebnis |
|---|---|
| `go build ./...` | Bestanden |
| `go vet ./...` | Bestanden |
| `go test ./cmd/... -count=1 -timeout=5m` | Bestanden |
| Vollständige `internal/traffic`-Suite, `-count=1 -timeout=20m -parallel=4` | Bestanden: 4.525 PASS, 6 SKIP, 0 FAIL; 227,944 s; Exitcode 0 |
| OpenWrt-Rezeptprüfung | Bestanden |
| OpenWrt-Dependency-Prüfung | Bestanden |
| SDK-Wrapper-Mock | Bestanden; Mock-IPKs für `mipsel_24kc`, kein realer R7800-IPK-Build |
| Package-Build-Mock | Unvollständig; äußerer Zeitlimitabbruch während des versionierten ARM-Host-Go-Aufrufs, daher kein PASS-Status |
| Echte SDK-/R7800-IPK-Erstellung | Nicht ausgeführt / nicht als bestanden gewertet |
| Router-Live-Test | Nicht ausgeführt; kein Gerätezugang in dieser Umgebung |

## Benchmark-Hinweis

Der einzelne Cache-Hit-Pfad zeigte im Go436/Go437-Vergleich niedrigere
Medianzeit und weniger `B/op` (siehe `CHANGES-Go437.md`). Beim vollständigen
1.000-Flow-Benchmark gab es Streuung und zusätzlichen Rekonstruktionsaufwand;
es wird daher kein genereller CPU-Gewinn behauptet. Die Speicherlayoutmessung
ist unabhängig davon und belegt die kleinere interne Cache-Repräsentation.

## Zielplattform und Upgrade

Bekanntes Zielprofil: Netgear R7800, OpenWrt 24.10.6, `ipq806x/generic`,
Qualcomm IPQ8065 / Cortex-A15, ABI `arm_cortex-a15_neon-vfpv4`.
OpenWrt-Paketversion: **437**. Persistierte Map-Formate und die öffentliche
`Flow`-Struktur ändern sich nicht; eine Datenmigration ist nicht erforderlich.

Der ARMv7-Build (`GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0`) ist ein
Cross-Build-Nachweis und kein Router-Live-Test. Binary:
`bin/trafficchartd-go437-armv7` (6.488.216 Byte), SHA-256:
`21fbc5493767895b55f42e98341f3a1b16ce61ca6c825c4e3a04ae07a5abb05b`.
Ein echter SDK-/IPK-Build sowie ein Live-Test bleiben bis zur Verfügbarkeit des
R7800-SDK und des Geräts offen.
