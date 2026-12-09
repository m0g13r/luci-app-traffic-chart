# DNS-Klassifizierungsprofil und Optimierung – Go423

## Befund aus dem Routerprofil

Der vom Nutzer bereitgestellte Go422-CPU-Profilauszug (30,10 s Aufnahme) weist aus:

- `dnsObserver.loadExisting`: 27,47 s kumuliert (97,38 %)
- `forEachAWKLine`: 27,48 s kumuliert (97,41 %)
- `dnsObserver.classifyDomain`: 27,42 s kumuliert (97,20 %)
- `classifyDomainApp`: 12,99 s kumuliert (46,05 %)
- `runtime.concatstrings`: 3,95 s flat (14,00 %)
- `runtime.memequal`: 5,46 s flat (19,35 %)
- `runtime.memmove`: 5,34 s flat (18,93 %)
- `stringslite.HasPrefix`: 1,85 s flat (6,56 %)

Das weist auf die DNS-Map-Wiederherstellung und nicht auf den nDPI-Paket-Dissector als dominanten Pfad dieses konkreten Profilfensters.

`newDNSObserver()` ruft `loadExisting()` beim Start einer Capture-Generation auf. Das Profil beweist daher eine sehr teure Restore-/Initialisierungsphase im Aufnahmefenster; es beweist nicht, dass derselbe Aufwand bei jedem Netzwerkpaket anfällt. Bei Capture-Generationsneustarts kann er erneut auftreten.

## Go423-Änderung

Der Go422-Code scannt `o.rules` bei jeder DNS-Zeile vollständig zweimal. Die Original-Shell-Implementierung in `traffic-chart_original/trafficchart-dns` verwendet bereits Maps für Exact-/Suffixregeln, separate Keyword-/Regex-Listen sowie `acache`/`gcache` mit 4.096 Einträgen.

Go423 bildet diese Datenstruktur im Go-Port nach und bewahrt die vorherige Go-Regelpriorität und Gruppenreihenfolge. Zusätzlich liest der Restore-Pfad die bereits eingelesenen Bytes ohne eine weitere String-Kopie.

## Lokaler synthetischer Benchmark

Kommando:

```sh
cd go
go test ./internal/traffic -run '^$' \\
  -bench '^BenchmarkDNSClassifierLargeRuleSet$' \\
  -benchtime=10x -benchmem -count=1
```

Ergebnis auf Intel Xeon Platinum 8573C, AMD64, mit 50.000 synthetischen Regeln:

| Pfad | Zeit/Hostname | Allokationen |
|---|---:|---:|
| Go423 indexiert | 1.532 ns | 0 B, 0 allocs |
| lineare Referenz (alter Go-Pfad) | 2.003.867 ns | 0 B, 0 allocs |

Der Benchmark misst nur Domain-Klassifizierung in einer synthetischen Regeltabelle. Er ist kein OpenWrt-/ARM-Router-Benchmark und keine Messung der gesamten `loadExisting()`-Dauer.

## Router-Abnahme

Go423 protokolliert nach `loadExisting()` einmalig eine Zeile der Form:

```text
trafficchartd capture: parsed N DNS rows (M classified, R domain rules) in DURATION
```

Für einen aussagekräftigen Vergleich sollen nach dem Update normale Bedingungen gelten und die Zeile aus einem frischen Capture-Start gesammelt werden. Anschließend muss ein neues `SIGUSR2`-Profil erst nach abgeschlossener DNS-Wiederherstellung aufgezeichnet werden, damit die verbleibende steady-state CPU nicht mit dem Restore-Aufwand vermischt wird.
