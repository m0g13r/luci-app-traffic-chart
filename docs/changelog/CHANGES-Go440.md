# Go440 – Conntrack-Cache-Hochwasser-Kapazität freigeben

## Ausgangslage

Go439 löste die Pointer-Referenzen der alten Cache-Generation, behielt aber
Map-Buckets und `values`-/`replies`-Backing-Arrays zur Wiederverwendung. Das ist
für normale Poll-Schwankungen sinnvoll, hält jedoch nach einer großen, nur
vorübergehenden Conntrack-Spitze unnötig viel Kapazität in beiden Generationen.

## Produktionsänderung

`go/internal/traffic/conntrack_dump_linux.go` ergänzt die interne
`conntrackSnapshotCache` um `highWaterCount` und eine hysteretische
Kapazitätsregel:

- Eine Rückgabe wird erst ab einem Hochwasser von mindestens 1.024 Cache-
  Einträgen erwogen.
- Erst wenn die neue Generation höchstens ein Viertel dieser Spitzenlast
  enthält (Rückgang um mindestens 4×), wird die aktive Cache-Map neu aufgebaut
  und werden übergroße `values`-/`replies`-Slices verkleinert.
- Die neu dimensionierten Slices behalten 25 % Wachstumsspielraum, damit
  moderate Folgeschritte nicht sofort erneut allokieren.
- Die alte Generation wird in demselben Commit vollständig von Map und
  Backing-Arrays getrennt, wenn sie im Verhältnis zur neuen Generation
  überdimensioniert ist. Die Felder werden auf `nil` gesetzt, damit die alten
  Speicherblöcke vom Garbage Collector zurückgewonnen werden können.
- Kleine Schwankungen behalten die vorhandene Wiederverwendung. Bei
  fehlgeschlagenen oder unvollständigen Dumps wird keine aktive Generation
  veröffentlicht; ein beobachteter Staging-Höchststand wird nur für die spätere
  Kapazitätsentscheidung festgehalten.

Keine Änderung an öffentlicher `Flow`-Struktur, Netlink-Dekodierung,
Conntrack-/NAT-/Reply-Semantik, DPI-Detektoren, Aggregator-Verträgen oder
persistierten Datenformaten.

## Regressionen

Neu:

- `TestConntrackSnapshotCacheReleasesHighWaterCapacityAfterLargeDrop` – baut
  eine 4.096-Einträge-Hochwasser-Generation auf 32 Einträge zurück, prüft die
  kompakte aktive Map/Slices und dass der Spare-Cache keine großen Arrays mehr
  referenziert.
- `TestConntrackSnapshotCacheKeepsCapacityForSmallFluctuations` – stellt
  sicher, dass ein Rückgang von 512 auf 400 Einträge keine unnötige
  Neuallokation oder Freigabe auslöst.

Die vorherigen Arena-/Payload-Referenztests bleiben erhalten.

## Grenzen der Aussage

Die Tests belegen die Freigabe von Go-Objekt-Referenzen und die strukturelle
Verkleinerung der Cache-Kapazitäten. Sie sind keine Messung des resident set
size auf einem R7800: Der Go-Runtime-Allocator kann freigegebene Heap-Seiten
weiter für spätere Allokationen vorhalten. Ein Geräte-RSS- oder
Langzeit-Router-Test wurde nicht durchgeführt.
