# Portierungs- und CPU-Audit Go413

## Ergebnis

Go413 ergänzt die in Go412 enthaltenen Capture-/DPI-Hotpath-Optimierungen um
eine gezielte Beschleunigung des periodischen ctnetlink-/Conntrack-Snapshot-
Pollers. Die Änderung vermeidet im stabilen Zustand pro Poll weitgehend
vollständige Flow-Decodes, neue große Cache-Maps, Canonical-Payload-Kopien und
eine zusätzliche vollständige `[]Flow`-Kopie vor der Aggregation.

## CPU-Messung

Intel Xeon Platinum 8573C, Linux; 1.000 stabile synthetische Conntrack-Flows:

| Messung | Vorher | Go413 |
|---|---:|---:|
| Zeit pro Snapshot | 2.302.640 ns | 609.646 ns |
| Allokationen | 1.004 | 7 |
| Zugewiesene Bytes | 550.775 B | 508 B |

Das entspricht in diesem isolierten Benchmark rund 73,5 % weniger Zeit pro
Snapshot und rund 99,3 % weniger Allokationen. Der einzelne Cache-Treffer
liegt bei 1.163 ns/op, 448 B/op und 3 Allokationen/op. Das sind Mikrobenchmarks
auf einem Xeon, keine Messung der gesamten Daemon-CPU und keine R7800-Messung.

## Geprüfte Korrektheit

- Cache-Hits prüfen unveränderte Attribute bytegenau; `CTA_TIMEOUT` wird wie
  bisher ignoriert.
- Ein erzwungener Digest-Kollisionsfall führt zum echten Decode/Miss.
- Counter-, State-, Zone- und Conntrack-ID-Änderungen invalidieren den Cache.
- Fehlerhafte Attribute werden abgewiesen; der Cache bleibt begrenzt.
- Ein unterbrochener Dump committet keine neue Cache-Generation.
- `ReadInto`-Puffer werden wiederverwendet; ein geschrumpfter Snapshot leert
  den unbenutzten Tail.
- Der Owned-Aggregator-Pfad wurde gegen den bisherigen Copy-Pfad auf identische
  serialisierte Snapshots geprüft.

Die gezielten Conntrack- und Ownership-Regressionen sind bestanden.

## Build- und Paketprüfungen auf dem verpackten Go413-Quellstand

| Prüfung | Ergebnis |
|---|---|
| `go build ./...` | Bestanden |
| `go vet ./...` | Bestanden |
| Gezielte Conntrack-/Owned-Regressionen | Bestanden |
| Statischer ARMv7-EABI5-Build | Bestanden |
| OpenWrt-Paketprüfer | Bestanden |
| OpenWrt-Abhängigkeitsprüfer | Bestanden |
| ZIP-Integrität / SHA-256 | Nach Erzeugung geprüft |

Der ARMv7-Daemon liegt im Paket unter `bin/trafficchartd-go413-armv7`; die
zugehörige Prüfsumme liegt direkt daneben.

**Vollständige Go-Testsuite:** nicht vollständig abgenommen. Der Go413-Aufruf
lieferte `cmd/trafficchartd` erfolgreich zurück, aber der Gesamtlauf im großen
`internal/traffic`-Paket wurde durch das Zeitlimit beendet, bevor ein
abschließender Paketstatus vorlag. Die gezielten Go413-Regressionen sind grün;
die Vollsuite wird daher ausdrücklich nicht als bestanden ausgewiesen.

## Abnahmegrenzen

Ein echter OpenWrt-SDK-/IPK-Build, privilegierter AF_PACKET-/ctnetlink-Live-Test,
NSS/QoS-Kerneltest sowie CPU-/Temperatur-/Paketverlustmessungen auf dem Netgear
R7800 bleiben offen. Die Xeon-Benchmarks erlauben keine Aussage zum gesamten
R7800-CPU-Prozentsatz. Vor einem produktiven Rollout sollte Go413 zunächst auf
einem Testgerät installiert und mit realem Traffic beobachtet werden.
