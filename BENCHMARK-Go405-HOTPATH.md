# Go405 – CPU-Hotpath-Benchmarks: erkannte aktive Flows

Stand: 03.12.2026

## Messmethode

- CPU: AMD EPYC 9V74, x86-64
- Go: `go1.23.2 linux/amd64`
- drei Wiederholungen pro Benchmark, jeweils `-benchtime=300ms`; Median in der Tabelle
- pro Test 256 unterschiedliche Flow-Tupel
- alle Flows sind vor Start des Timers bereits als `HTTPS` klassifiziert und `detectionComplete`
- DPI-Map-Einträge, Flow-States, directional cache keys und Refresh-Zeitpunkte sind vor dem Timer vorbereitet
- vier Fälle: TCP/UDP und IPv4/IPv6
- `-benchmem` misst Heap-Bytes und Heap-Allokationen pro Paket

Damit wird der steady-state Paketpfad bereits erkannter Verbindungen verglichen. Die Messung enthält weder Socket-/Capture-Kosten noch den kompletten `trafficchartd`-Prozess und ist kein Router-CPU-Benchmark.

## Ergebnisse – gesamte Hotpath-Änderung

Baseline ist der vorherige CPU-Hotpath-Kandidat vor den Completed-Flow-Optimierungen. Die aktuelle Version enthält Lazy-SNI-Key-Erzeugung, gecachte DPI-Map-Tupel, begrenzten DPI-Map-Refresh und die binäre Endpoint-Kanonisierung mit `netip.Addr.Compare`.

| Bereits erkannter Flow | Vorher | Aktuell | Laufzeitänderung | Allokationen vorher → aktuell | Bytes vorher → aktuell |
|---|---:|---:|---:|---:|---:|
| IPv4 TCP | 658,7 ns | 72,02 ns | −89,1 % | 10 → 0 | 176 B → 0 B |
| IPv4 UDP | 685,0 ns | 71,06 ns | −89,6 % | 10 → 0 | 176 B → 0 B |
| IPv6 TCP | 3.313 ns | 77,68 ns | −97,7 % | 50 → 0 | 1.000 B → 0 B |
| IPv6 UDP | 3.202 ns | 75,95 ns | −97,6 % | 50 → 0 | 1.000 B → 0 B |

Die zusätzliche v2-Stufe gegenüber dem unmittelbar vorherigen Follow-up (Median 134,3/136,2/307,1/341,1 ns) reduziert die gemessene Laufzeit um weitere 46,4 % / 47,8 % / 74,7 % / 77,7 %.

Diese Werte beschreiben ausschließlich `nativeDPIReader.processPacket` im Mikrobenchmark. Sie sind **keine** Aussage über die gesamte CPU-Last des R7800.

## Was v2 zusätzlich ändert

Der bidirektionale Flow-Key und die Richtungsermittlung sortierten Endpunkte zuvor durch formatierte Adress-/Porttexte. Der Code verwendete dafür Stack-Puffer und vermied zwar Heap-Allokationen, formatierte IPv6 aber weiterhin auf jedem Paket. Das CPU-Profil zeigte `net/netip.Addr.appendTo6` als größten Einzelanteil und `compareNativeDPIEndpoints` mit rund 69 % kumulierter Zeit im vorherigen Profil.

Jetzt verwendet der rein interne Comparator `netip.Addr.Compare` und numerische Portvergleiche. Er braucht keine Stringformatierung mehr. Die dadurch geänderte 0/1-Reihenfolge ist nur die interne Kanonisierung von bidirektionalen Flow-Keys und Richtungs-Slots; beide Richtungen werden weiterhin erfasst. Externe DPI-/GTP-Tupel werden weiterhin aus den bestehenden Originaladressen und Ports im bisherigen Textformat veröffentlicht.

Das aktuelle Profil enthält keinen `Addr.AppendTo`-/`appendTo6`-Hotspot mehr. Der verbleibende Aufwand liegt vor allem in der Flow-State-Map-Suche und im Hashing/Vergleich des Map-Keys.

## Reproduzieren

Im Verzeichnis `go/` nach dem vorbereiteten Build-Schritt für die gebündelte, checksum-geprüfte libinjection-Abhängigkeit:

```sh
go test ./internal/traffic -run '^$' \
  -bench '^(BenchmarkNativeDPICompletedHTTPSv[46](TCP|UDP)|BenchmarkNativeDPIDetectionFlowKey|BenchmarkNativeDPITCPDirection)$' \
  -benchmem -benchtime=300ms -count=3
```

Benchmarkquelle: `internal/traffic/cpu_followup_benchmark_test.go`.
Rohdaten: `BENCHMARK-RAW-Go405-COMPLETED-FLOWS.txt`.
CPU-Profil (x86-64-Entwicklungsrechner): `BENCHMARK-PROFILE-Go405-HOTPATH-V2.txt`.

## Weitere Änderungen im Paketpfad

1. SNI-TCP-Map-Adressen werden im `detectionComplete`-Pfad nicht mehr pauschal für jedes Payload-Paket formatiert. Der Stream-Schlüssel wird erst berechnet, wenn SMB, HTTP/IPP oder DNS/TCP tatsächlich einen vorhandenen Stream prüfen müssen.
2. Die `dpi.map`-Directional-Textschlüssel werden nach Klassifizierung im Flow-State gecacht. Das bestehende externe Textformat bleibt unverändert.
3. Die DPI-Map-Aktualisierung wird pro Flussrichtung auf höchstens einmal in fünf Sekunden begrenzt. Die TTL wird dabei weiterhin aktualisiert; die bestehende Dirty-/Persistenzlogik von `recordWithRisk` bleibt erhalten.
4. Der interne Flow-Key verwendet `netip.Addr` als Wert statt formatierter Strings. Die kanonische Endpunktreihenfolge erfolgt jetzt mit `Addr.Compare` und numerischen Ports; Textformatierung des Schlüssels entfällt im Paketpfad.

## Funktionsumfang und Grenzen

- BPF-Filter, Capture-Registrierung, DPI-Erkennungsregeln, Protokollbudgets und die externen `dpi.map`-/`gtp.map`-Formate wurden nicht geändert.
- Keine zusätzliche Laufzeit-Statistik und kein zusätzliches Capture-Logging.
- Die Lazy-Stream-Prüfung bleibt für SMB, HTTP/IPP und DNS/TCP aktiv, wenn der jeweilige Parser einen bestehenden Stream benötigt.
- Der vollständige `go test ./internal/traffic -count=1`-Lauf ist nicht abgeschlossen; ein vollständiger Paketlauf überschritt das Zeitlimit. Er wird nicht als bestanden behauptet.
- OpenWrt-SDK/IPK-Build und Live-CPU-A/B-Messung am Netgear R7800 sind offen.
