# Go438 – kanonische Conntrack-Netlink-Payloads blockweise speichern

## Ausgangslage

Der Conntrack-FASTPATH-Cache hielt bislang pro geänderter Flow-Payload eine
separate kanonische Byte-Slice. Bei einem Snapshot mit vielen geänderten
Flows verursachte das eine kleine Heap-Allokation je Eintrag. Unveränderte
Payloads wurden bereits über Referenzen in die nächste Generation übernommen;
der neue Schritt reduziert die Einzelallokationen beim Aufbau einer Generation.

## Umsetzung

- Kanonische Payloads werden append-only in gemeinsam genutzten, unveränderlichen
  Blöcken mit 4 KiB Zielgröße abgelegt.
- `conntrackPayloadRef` speichert weiterhin nur Blockzeiger, Offset und Länge;
  der Eintrag vergrößert sich nicht durch einen kopierten Byte-Slice-Header.
- Der Block-Struct hält seine Byte-Speicherung als exakt dimensionierte
  `[]byte`-Allokation. Ein inline eingebettetes 4-KiB-Array wurde verworfen,
  weil die Go-Allocator-Größenklasse mehr Speicher rundete als der Payload-Slice
  Ansatz.
- Cache-Hits teilen unveränderliche Block-/Offset-Referenzen zwischen
  Generationen; die Byte-Daten werden dafür nicht erneut kopiert.
- Einträge, die größer als ein regulärer 4-KiB-Block sind, erhalten eine
  exakt dimensionierte Einzelallokation und belegen keinen appendbaren
  Staging-Block.
- Bytegenaue Kollisionsprüfung, `CTA_TIMEOUT`-Ausnahme, Attributreihenfolge,
  failed-dump-Rollback, Cache-Obergrenze und Commit erst nach vollständigem Dump
  bleiben erhalten.
- Öffentliche `Flow`-Struktur, NAT-/Reply-Semantik, DPI-Erkennung und
  Aggregator-Vertrag bleiben unverändert.

## Benchmark

`BenchmarkConntrackCanonicalPayloadStorage1000Entries`, Linux/amd64, Go,
3 Läufe mit `-benchtime=500ms`:

| Variante | Median ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| Ein Slice je Eintrag (Referenz) | 182.084 | 224.000 | 1.000 |
| Gemeinsame 4-KiB-Blöcke | 172.347 | 218.784 | 106 |

Das entspricht 89,4 % weniger Allokationen und 2,3 % weniger angeforderten
Bytes im isolierten Payload-Speicherbenchmark. Der gemessene Median war rund
5,3 % niedriger; diese Messung beschreibt nicht die vollständige
Conntrack-Pollzeit und ist kein allgemeiner CPU-Gewinn-Nachweis.

## Validierung

- Gezielte Generationen-, Kollisions-, Timeout-, NAT- und Oversize-Tests:
  bestanden.
- Vollständige `go test -p=1 ./... -count=1 -timeout=20m -parallel=4`:
  4.554 PASS, 6 SKIP, 0 FAIL; Exitcode 0.
- `go build -p=1 ./...`: bestanden.
- `go vet -p=1 ./...`: bestanden.
- Echter OpenWrt-SDK/IPK-Build und Router-Live-Test müssen separat auf dem
  R7800-Zielsystem durchgeführt werden; SDK-Wrapper-Mocks ersetzen diese
  Geräteabnahme nicht.
