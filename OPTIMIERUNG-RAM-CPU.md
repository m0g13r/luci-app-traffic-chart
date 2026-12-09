# RAM-/CPU-Optimierung des Aggregator-Polls (ohne Funktionsänderung)

Gemessen wurde der Produktivpfad `PollWithWiFiAtEpochOwned` (so ruft ihn `cmd/trafficchartd` auf)
mit `FASTPATH=1` (Default). Der bisherige Benchmark `BenchmarkAggregatorPoll` geht über `Poll`
und enthält zusätzlich eine Slice-Kopie, die der Daemon nie macht. Neu: `BenchmarkAggregatorPollOwned`.

## Änderungen

1. `legacyIPv6Short` (IPv4-Zweig) und `dnsClientIP` nutzen den vorhandenen, begrenzten
   Adress-Text-Cache `addrString` statt pro Flow und Poll `netip.Addr.String()` neu zu formatieren.
2. `fbname` baut den Schlüssel `proto/port` in einem Stack-Puffer; der Map-Lookup per
   `string(buf)` allokiert nicht. Der Fallback-Text `[proto/port]` braucht nur noch eine Allokation.
3. Die pro Poll neu angelegten Maps `seen` und die FASTPATH-Staging-Map werden wiederverwendet
   (`aggregate_scratch.go`). Oberhalb von 8192 Einträgen werden sie verworfen, sodass ein
   kurzer Flow-Burst keinen Speicher dauerhaft bindet.
4. `aggregateFastEntry.class` ist jetzt `*trafficClass`. Der Eintrag war 168 Byte groß, und Go
   legt Map-Werte über 128 Byte einzeln auf dem Heap ab (1 Allokation pro Flow und Poll).
   Jetzt liegt er inline in der Map, und `fastClassPtr` übernimmt die Klasse unverändert,
   solange sie gleich bleibt.

## Ergebnis (Median aus 3 Läufen, FASTPATH=1, 2000 Flows, davon 0 aktiv)

| | vorher | nachher |
|---|---|---|
| Zeit pro Poll | 4,28 ms | 3,88 ms |
| Heap-Bytes pro Poll | 818 KB | 199 KB (−76 %) |
| Allokationen pro Poll | 16.070 | 8.065 (−50 %) |

Bei 500 Flows: 247 KB → 93 KB pro Poll, 4.070 → 2.065 Allokationen. Weniger Müll heißt seltenere
GC-Läufe und niedrigeren RSS-Spitzenwert. Das ist auf einem Router mit wenig RAM der eigentliche Gewinn.

## Nicht verändert

Keine Funktion, kein Limit, kein Feature-Schalter, keine Ausgabeformate, keine Reihenfolgen.
Die BusyBox-AWK-nachbildenden Teile (Host-GC, Hash-Walk-Reihenfolge) wurden bewusst nicht angefasst.

## Prüfung

- `go build`, `go vet`, statischer ARMv7-Build (`CGO_ENABLED=0 GOARCH=arm GOARM=7`): erfolgreich
- `go test ./...`: dieselben 54 Tests schlagen vorher wie nachher fehl (Umgebung: kein BusyBox-awk,
  kein `/sbin/tc`, 64-bit-`Atoi`). Die Fehlermengen sind identisch.
- Neue Tests `optimize_equiv_test.go` (fbname gegen die alte Implementierung, IPv4-Text, keine
  veralteten Einträge in den wiederverwendeten Maps); `-race` auf den betroffenen Tests: sauber.
- Nicht geprüft: Live-Lauf auf dem Router, vollständiger OpenWrt-SDK-Build.
