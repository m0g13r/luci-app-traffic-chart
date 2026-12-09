# Go439 – Conntrack-Arena-Retention und Sparse-Update-Benchmarks

Messumgebung: Linux/amd64, Go 1.23.2, Intel Xeon Platinum 8573C. Alle
Benchmarkwerte sind lokale Mikrobenchmarks, keine Router-RSS- oder
Produktionslastmessung.

## 1. Sparse Generation Churn

`TestConntrackSnapshotSparseUpdatesUseRightSizedBlocks` erstellt 64 Flows und
ändert pro vollständiger Generation genau einen Flow. Nach 64 Generationen
werden die 64 aktiven Payload-Blöcke gezählt:

| Kennzahl | Go439 | Vorheriges fixes 4-KiB-Layout |
|---|---:|---:|
| Eindeutige aktive Blöcke | 64 | 64 |
| Reservierte Blockkapazität | 16.384 B | 262.144 B |
| Live-Payload | 13.568 B | 13.568 B |
| Kapazität je Block | 256 B | 4.096 B |

Die Vergleichsspalte ist die deterministische Rechnung 64 × 4.096 Byte für
das zuvor verwendete feste Blocklayout. Go439 reserviert in diesem kontrollierten
Fall 93,75 % weniger Blockkapazität.

## 2. Ein geänderter Flow pro 1.000-Flow-Snapshot

Benchmark: `BenchmarkConntrackSnapshotSparseChanged1000Entries`, jeweils ein
geänderter Flow pro Poll, alle anderen 999 Einträge unverändert. Drei Läufe mit
`-benchtime=500ms -count=3 -benchmem`:

| Lauf | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| 1 | 481.220 | 4.258 | 31 |
| 2 | 699.955 | 4.002 | 31 |
| 3 | 572.431 | 4.020 | 31 |
| Median | 572.431 | 4.020 | 31 |

## 3. Alle 1.000 Payloads werden neu gespeichert

Benchmark: `BenchmarkConntrackCanonicalPayloadStorage1000Entries`, drei
500-ms-Läufe:

| Variante | ns/op (Läufe) | Median ns/op | B/op | allocs/op |
|---|---:|---:|---:|---:|
| Ein Slice je Payload | 389.040 / 309.410 / 531.361 | 389.040 | 224.000 | 1.000 |
| Adaptive Shared-Blöcke | 317.105 / 438.220 / 293.154 | 317.105 | 218.624 | 112 |

Das entspricht 88,8 % weniger Allokationen und 2,4 % weniger B/op in diesem
Speicherbenchmark. Die gemessene Zeitstreuung ist erheblich; daraus wird kein
allgemeiner CPU-Vorteil abgeleitet.

## 4. Stabiler 1.000-Flow-Snapshot

`BenchmarkConntrackSnapshotStable1000Entries` prüft Reverse-, Reply-Port- und
NAT-Override-Fälle. Alle drei Varianten meldeten 7 allocs/op. Die ns/op-Werte
streuten über die drei Läufe zwischen 353.591 und 712.503 ns/op. Der Benchmark
belegt keinen pauschalen Pollzeitgewinn; er dient als Regressionstracking für
den stabilen Snapshot-Pfad.

## 5. Reproduktion

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOMAXPROCS=4 \
  go test -p=1 ./internal/traffic -run '^$' \
  -bench '^(BenchmarkConntrackSnapshotSparseChanged1000Entries|BenchmarkConntrackCanonicalPayloadStorage1000Entries|BenchmarkConntrackSnapshotStable1000Entries)$' \
  -benchmem -count=3 -benchtime=500ms
```
