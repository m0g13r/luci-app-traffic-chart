# Go437 – Conntrack-FASTPATH-Cache kompakt speichern

## Ziel

Die Conntrack-Flow-Datenhaltung wurde auf redundante Original-/Reply-Tupel im
zweifach gepufferten Snapshot-Cache untersucht. Die öffentliche `Flow`-Struktur
bleibt unverändert, weil sie vom Parser, Aggregator und weiteren Laufzeitpfaden
als vollständiger Datensatz verwendet wird. Komprimiert wird ausschließlich
die interne Cache-Repräsentation.

## Umsetzung

- Neue interne `conntrackCachedFlow`-Repräsentation statt eines vollständigen
  `Flow`-Werts je Cacheeintrag.
- Bei exakt umgekehrtem Reply-Tupel werden Ziel-/Quelladresse und Ports aus dem
  Original-Tupel abgeleitet. Ein zweites Reply-Tupel wird nicht gespeichert.
- NAT-/asymmetrische Reply-Tuples bleiben verlustfrei erhalten. Nur diese Fälle
  benutzen einen kompakten Override-Sidecar aus 16-Byte-Adressfeldern,
  Portfeldern und Presence-/IPv4-Flags.
- Bei Cache-Hits wird die kompakte Repräsentation direkt in die nächste
  Cachegeneration übernommen. Sie wird nicht erst in `Flow` zurückgewandelt
  und danach erneut komprimiert.
- Die öffentliche `Flow`-Struktur, Netlink-Dekodierung, Digest-/Kollisionsprüfung,
  20.000-Einträge-Grenze, Cache-Commit nach vollständigem Dump und die
  unveränderte Snapshot-Semantik bleiben erhalten.
- Reply-Override-Slots werden auch bei Digest-Kollisionsersetzungen pro
  Kandidat wiederverwendet; ein Wechsel NAT → Reverse → NAT wächst nicht mit
  verwaisten Override-Einträgen.

## Speicherlayout

Messung mit `unsafe.Sizeof` unter Linux/amd64 und dem verwendeten Go-Compiler:

| Cachebestandteil | Byte je Flow | Vergleich |
|---|---:|---|
| Öffentliche `Flow`-Struktur | 256 | Referenz |
| Kompakter Cache-Flow, Reverse-Tupel | 200 | 56 Byte weniger |
| Kompakter NAT-Reply-Override | 38 | separater Sidecar nur bei Bedarf |
| NAT-Cache-Flow einschließlich Override | 238 | 18 Byte weniger als `Flow` |

Bei 20.000 Einträgen in jeder der beiden Cachegenerationen entspricht das
rechnerisch bis zu 2.240.000 Byte weniger für reine Reverse-Tupel oder
720.000 Byte weniger bei ausschließlich NAT-/asymmetrischen Reply-Tuples.
Das sind Layout-/Kapazitätsrechnungen für die Flow-Daten im Cache, keine
Messung des gesamten Prozess-RSS; Map-Buckets, kanonische Netlink-Payloads,
Allokator-Overhead und die ausgegebenen öffentlichen `Flow`-Snapshots sind
nicht darin enthalten. ARMv7 kann aufgrund anderer Alignment-Regeln andere
absolute Struct-Größen haben.

## CPU-/Allokationsmessungen

Der isolierte Cache-Hit-Benchmark aus Go436 lag bei etwa 602 ns/op und
448 B/op (3 Allokationen). Go437 lag in einem Vergleichslauf bei etwa 461 ns/op
und 384 B/op (weiterhin 3 Allokationen). Diese Werte betreffen den einzelnen
Dekodier-/Cache-Hit-Pfad, nicht den vollständigen 1.000-Flow-Dump.

Der vollständige stabile 1.000-Flow-Benchmark wurde in Go437 in drei Fällen
aufgeteilt: normales Reverse-Tupel, abweichender Reply-Port und NAT-Reply mit
überschriebener Zieladresse. Die Messläufe zeigten merkliche Laufzeitstreuung;
für eine belastbare Aussage zum vollständigen Dump wird deshalb kein pauschaler
CPU-Gewinn behauptet. Insbesondere kostet die Rekonstruktion des öffentlichen
`Flow`-Werts auf Cache-Hits zusätzliche CPU-Arbeit. Der Schwerpunkt dieser
Änderung ist die geringere Cache-Speicherbelegung und weniger kopierte
Reply-Tupel-Daten.

## Unveränderte Semantik

- Original- und Reply-Adressen sowie Reply-Ports bleiben auch für NAT-Flows
  erhalten.
- IPv4, IPv6 und IPv4-mapped-IPv6 werden getrennt round-tripped.
- Conntrack-ID-/VLAN-Presence, Zone, ExtraID, Fwmark, MACs, Zähler und State
  bleiben erhalten.
- `snapshotUnchanged` ist weiterhin ein Hinweis für den aktuellen Poll und
  wird nicht dauerhaft in die Cachegeneration persistiert.
- DPI-/App-/Protokollerkennung und Erkennungsregeln wurden nicht verändert.
