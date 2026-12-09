# Go440 – Conntrack-Cache-Hochwasser und Kapazitätsregression

## Prüfszenario

`TestConntrackSnapshotCacheReleasesHighWaterCapacityAfterLargeDrop` setzt beide
Cache-Generationen auf eine zuvor erreichte Größe von 4.096 Einträgen und lässt
anschließend einen vollständigen Dump mit 32 Einträgen committen.

| Messpunkt | Vorher | Go440 nach Commit |
|---|---:|---:|
| Aktive Cache-Einträge | 4.096 | 32 |
| Aktive `values`-Kapazität | 4.096 | höchstens 40 |
| Aktive `replies`-Kapazität | 2.048 | höchstens 40 |
| Spare-Cache Map | große Map | `nil` |
| Spare-Cache `values`-/`replies`-Arrays | große Arrays | `nil` |

Die aktive `entries`-Map wird mit dem aktuellen Live-Bestand neu aufgebaut.
Die Slice-Kapazitäten behalten 25 % Wachstumsspielraum. Für einen kleineren
Rückgang (512 auf 400 Einträge) prüft ein separater Test, dass die bestehenden
Buffers wiederverwendet werden.

## Schwellenwert

Die Rückgabe erfolgt nur bei mindestens 1.024 beobachteten Einträgen und einem
Rückgang auf höchstens 25 % des jeweiligen Hochwassers. Dadurch werden kleine
und mittlere Schwankungen nicht mit wiederholtem Map-Rehashing belastet.

## Aussagekraft und Grenzen

Dies ist eine deterministische Kapazitäts-/Lebensdauerprüfung, kein
ns/op-Benchmark und keine Messung von Prozess-RSS. Das Leeren bzw. Abtrennen
alter Cache-Referenzen ermöglicht die Rückgewinnung durch den Garbage
Collector; es garantiert nicht, dass die Go-Runtime den entsprechenden Heap
unmittelbar an das Betriebssystem zurückgibt. Ein echter OpenWrt-/R7800-
Langzeitlauf steht aus.

## Reproduktion

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOMAXPROCS=4 \
  go test -p=1 ./internal/traffic -run \
  'TestConntrackSnapshotCache(ReleasesHighWaterCapacityAfterLargeDrop|KeepsCapacityForSmallFluctuations)$' \
  -count=1 -v
```
