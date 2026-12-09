# Go439 – Conntrack-Arena-Retention und sparse Updates

## Ziel

Go438 führte unveränderliche, blockweise gespeicherte kanonische Conntrack-
Netlink-Payloads ein. Go439 untersucht die Lebensdauer dieser Blöcke über
mehrere Poll-/Snapshot-Generationen und verhindert, dass der inaktive
Spare-Cache alte Payload- und Stringreferenzen unnötig festhält.

## Produktionsänderungen

### 1. Alte Generation nach Commit freigeben

`go/internal/traffic/conntrack_dump_linux.go` erhält
`conntrackSnapshotCache.releaseGenerationReferences()`.

Nach einem vollständig abgeschlossenen Dump wird die bisher aktive Generation
als wiederverwendbarer Scratch-Puffer zurückgelegt. Vorher werden ihre
Pointer-haltigen Cache-Einträge vollständig genullt, die Eintrags-Map geleert,
Payload- und Reply-Slices auf Länge null gesetzt und der Zeiger auf den letzten
Arena-Block entfernt. Die Backing-Arrays und Map-Kapazitäten bleiben für den
nächsten Poll verfügbar.

Wichtig für die Lebensdauer: Die neue aktive Generation besitzt ihre eigenen
`conntrackPayloadRef`-Referenzen. Unveränderte Einträge teilen weiterhin die
Blöcke, die sie benötigen. Das Löschen der alten Cachewerte gibt deshalb nur
Blöcke frei, die nicht mehr über die neue Generation referenziert werden. Ein
abgebrochener oder unvollständiger Dump committet weiterhin nichts und lässt
die letzte gültige aktive Generation unverändert.

### 2. Arena-Blöcke für sparse Änderungen dimensionieren

Die bisherige feste Reservierung von 4 KiB pro erstmalig benötigtem Block wird
auf geometrisches Wachstum umgestellt:

- Anfangsreservierung: 256 Byte
- Verdopplung bei Bedarf
- maximale Standardblockgröße: 4 KiB
- Payloads über 4 KiB: exakt dimensionierte Einzelallokation

Bei vielen Änderungen in einer Generation wächst die Arena weiterhin bis zu
effizienten 4-KiB-Blöcken. Bei nur einem oder wenigen geänderten Flows wird
nicht mehr automatisch ein nahezu leerer 4-KiB-Block erzeugt. Die kanonische
Bytefolge, exakte Digest-Kollisionsprüfung und CTA_TIMEOUT-Ausnahme bleiben
unverändert.

## Messungen

Der neue Langzeit-/Sparse-Churn-Test ändert 64 Flows in 64 aufeinanderfolgenden
Generationen jeweils einzeln. Am Ende hält die aktive Generation 64 eindeutige
Blöcke mit insgesamt 16.384 Byte reservierter Blockkapazität für 13.568 Byte
Live-Payload. Mit dem vor Go439 festen 4-KiB-Blockansatz wären bei derselben
Verteilung 64 × 4.096 = 262.144 Byte Blockkapazität reserviert worden. Die
reservierte Blockkapazität sinkt in diesem kontrollierten Sparse-Szenario um
93,75 %.

Der Benchmark `BenchmarkConntrackSnapshotSparseChanged1000Entries` ändert in
einem Snapshot mit 1.000 Flows jeweils genau einen Flow. Drei 500-ms-Läufe
ergaben 481.220 / 699.955 / 572.431 ns/op, 4.258 / 4.002 / 4.020 B/op und
31 allocs/op. Der Median beträgt 572.431 ns/op und 4.020 B/op.

Der isolierte 1.000-Payload-Speicherbenchmark ergab:

| Variante | Median ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| Ein Slice je Payload | 389.040 | 224.000 | 1.000 |
| Adaptive Shared-Blöcke | 317.105 | 218.624 | 112 |

Die Allokationszahl sinkt in diesem Benchmark um 88,8 %, die Byte-Allokation
um 2,4 %. Die Laufzeitwerte sind lokale Mikrobenchmarks; daraus wird kein
pauschaler CPU- oder RSS-Gewinn für einen laufenden R7800 behauptet.

## Regressionen

Neu hinzugefügt:

- `TestConntrackSnapshotReleasesSpareGenerationPayloadReferences`
- `TestConntrackSnapshotSparseUpdatesUseRightSizedBlocks`

Die Tests prüfen, dass inaktive Generationen ihre Payload-/Stringreferenzen
verlieren, dass unveränderte Einträge weiterhin ihre benötigten Blöcke teilen,
dass geänderte Einträge keine obsolete Referenz behalten und dass viele
aufeinanderfolgende Einzeländerungen keine 4-KiB-Blockreservierung je Flow
aufbauen.

Bestehende Tests für Digest-Kollisionen, exakte Payloadbytes, Oversize-
Attribute, NAT-/Reply-Overrides, fehlgeschlagene Dumps, `ReadInto`-Puffer und
die 20.000-Flow-Cachegrenze bleiben enthalten.

## Verifikation

- Vollständige Go-Suite: 4.554 PASS, 6 SKIP, 0 FAIL, Exitcode 0.
- `go test -json -p=1 ./... -count=1 -timeout=20m -parallel=4`.
- `go build -p=1 ./...`: bestanden.
- `go vet -p=1 ./...`: bestanden.
- OpenWrt-Rezept- und Dependency-Prüfung: bestanden.
- OpenWrt-SDK-Wrapper-Mock: bestanden; Mock-IPKs für `mipsel_24kc`, Version 439.
- OpenWrt-Package-Build-Mock: bestanden; Legacy-Host-Go/AMD64- und versionierter Host-Go/ARM-Pfad.
- ARMv7-Cross-Build: bestanden, statisches ELF32 ARM EABI5, `GOARM=7`.

Die Mock-Prüfungen sind keine echten SDK-/Geräteprüfungen. Ein echter
OpenWrt-24.10.6-SDK/IPK-Build für `ipq806x/generic` sowie ein Router-Live-Test
wurden nicht ausgeführt.
