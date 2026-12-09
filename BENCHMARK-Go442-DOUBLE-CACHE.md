# Go442 – Benchmark der Conntrack-Cache-Retention

## Setup

- Linux/amd64, Go 1.23.2
- Intel Xeon Platinum 8370C @ 2.80 GHz
- `GOMAXPROCS=4`
- 5.000 stabile Conntrack-Einträge
- `go test -run '^$' -bench '^BenchmarkConntrackSnapshotStableCacheRetention$' -benchtime=500ms -count=3 -benchmem ./internal/traffic`

## Rohwerte

| Variante | Laufzeit | B/op | allocs/op | retained-array-B |
|---|---:|---:|---:|---:|
| Double-Generation (1) | 5.193 ms | 1.562 | 11 | 3.751.280 |
| Double-Generation (2) | 5.798 ms | 1.596 | 11 | 3.751.280 |
| Double-Generation (3) | 6.034 ms | 1.550 | 11 | 3.751.280 |
| Spare verwerfen (1) | 15.303 ms | 5.088.229 | 31 | 2.416.184 |
| Spare verwerfen (2) | 13.519 ms | 5.088.138 | 31 | 2.416.184 |
| Spare verwerfen (3) | 16.577 ms | 5.088.163 | 31 | 2.416.184 |

## Auswertung

Die experimentelle Variante reduziert die nach dem Commit gehaltene
Slice-/Arena-Kapazität um 1.335.096 Byte beziehungsweise rund 35,6 %. Die
mittlere Laufzeit steigt von rund 5,67 ms auf 15,13 ms (rund 2,67×). Die
Allokationsmenge steigt im Mittel von rund 1,57 KiB auf 5,09 MB pro Dump; die
Allokationszahl von 11 auf 31.

Die Einsparung betrifft nur den im Benchmark erfassten idle backing storage.
Während ein Dump gebaut wird, bleiben alte aktive und neue Staging-Generation
für die Transaktionssicherheit gleichzeitig erforderlich. Die Metrik lässt
Map-Buckets aus, da Go deren internen Speicher nicht über eine stabile
öffentliche API ausweist. Die Ergebnisse sind kein RSS-/Router-RAM-Wert.

**Entscheidung:** keine Änderung am Produktionspfad. Die Einsparung des
idle-Slice-Speichers steht in diesem stabilen 5.000-Einträge-Szenario in keinem
angemessenen Verhältnis zur zusätzlichen Allokation und Laufzeit.
