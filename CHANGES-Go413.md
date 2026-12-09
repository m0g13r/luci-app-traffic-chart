# Go413 – Conntrack-Snapshot-Poller und Flow-Buffer

Go413 reduziert die CPU- und GC-Arbeit im periodischen Conntrack-Polling.

## Änderungen

- Streaming-Fingerprint mit `hash/maphash`; `CTA_TIMEOUT` wird ausgelassen,
  da es sich timerbedingt verändert und keine Flow-Daten repräsentiert.
- Digest-Treffer werden bytegenau verifiziert; Hash-Kollisionen können keine
  falsche Flow-Wiederverwendung verursachen.
- Unveränderte Einträge teilen unveränderliche Canonical-Bytes zwischen
  Generationen.
- Zwei wiederverwendete Cache-Maps plus kompakte Index-Slice begrenzen
  temporäre Objekte und Map-Neuaufbau.
- Neue Cache-Generation wird erst nach vollständigem Netlink-Dump committet.
- `ConntrackSnapshotReader.ReadInto` nutzt einen wiederverwendeten `[]Flow`-
  Puffer; der Owned-Aggregator-Pfad vermeidet die zusätzliche vollständige
  Slice-Kopie.
- Unbenutzte Flow-Slots werden beim Schrumpfen des Snapshots geleert.
- ARMv7-Grenzwertvergleich verwendet explizite unsigned Breite und wurde durch
  einen statischen ARM-EABI5-Cross-Build geprüft.

## Messung

Auf Intel Xeon Platinum 8573C, Linux, mit 1.000 stabilen synthetischen Flows:

| Messung | Vorher | Go413 |
|---|---:|---:|
| Zeit pro Snapshot | 2.302.640 ns | 609.646 ns |
| Allokationen | 1.004 | 7 |
| Zugewiesene Bytes | 550.775 B | 508 B |

Die Werte gelten für den isolierten Conntrack-Snapshot-Benchmark, nicht für
die gesamte Router-CPU.

## Teststatus

Gezielte Conntrack-/Ownership-Tests, `go build`, `go vet`, ARMv7-Cross-Build
und beide OpenWrt-Verifier bestanden. Die vollständige Go413-Testsuite konnte
in dieser Umgebung nicht mit abschließendem Exit-Code beendet werden; sie
wird ausdrücklich nicht als bestanden bezeichnet. Ein echter SDK-/IPK-Build
und Hardwaretest bleiben offen.
