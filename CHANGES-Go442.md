# Go442 – Conntrack-Doppelgenerationen vermessen

Go442 untersucht, ob die zwei Conntrack-Cache-Generationen während eines
vollständigen Dumps beziehungsweise im Leerlauf ohne unverhältnismäßige Kosten
reduziert werden können.

Dazu wurde `BenchmarkConntrackSnapshotStableCacheRetention` ergänzt. Der
Benchmark vergleicht bei 5.000 stabilen Einträgen die normale Wiederverwendung
beider Generationen mit einer experimentellen Variante, die den ungenutzten
Spare-Cache nach jedem erfolgreichen Commit verwirft.

Ergebnis: Das Verwerfen senkt die nach dem Commit gemessene Slice-/Arena-
Kapazität von 3.751.280 auf 2.416.184 Byte (−35,6 %). Dafür steigt die
Dump-Laufzeit im Mittel von ca. 5,67 ms auf ca. 15,13 ms (ca. 2,67×) und die
pro Operation allokierte Datenmenge von ca. 1,57 KiB auf ca. 5,09 MB. Die Zahl
der Allokationen steigt von 11 auf 31 pro Operation.

Auf Basis dieses Messergebnisses wird die experimentelle Verwerf-Strategie
nicht in den Produktionspfad übernommen. Die bestehende Double-Buffer-Strategie
bleibt erhalten: Sie bewahrt die letzte vollständig bestätigte Generation
während eines neuen Dumps und vermeidet bei stabilen Snapshots die erneute
Allokation großer Maps, Slices und Payload-Arenen. Die bestehenden Rollback-
Tests bleiben Teil der vollständigen Suite.

Die Metrik `retained-array-B` zählt exakt die Slice-Backing-Arrays und
kanonischen Payload-Block-Kapazitäten. Sie enthält ausdrücklich keine Go-Map-
Buckets, weil deren Größe keine stabile öffentliche Go-Laufzeitmetrik ist.
Sie ist auch keine Messung von Prozess-RSS oder Router-RAM. Der Benchmark ist
linux/amd64, Go 1.23.2, Intel Xeon Platinum 8370C.

Es wurden keine Produktionsfunktionen, öffentlichen `Flow`-Felder,
Conntrack-Parsing-/NAT-/Reply-Semantik, DPI-Regeln oder persistierten Formate
geändert. `VERSION` und OpenWrt-Paketversion werden auf Go442 ausgerichtet.
