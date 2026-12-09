# Go441 – Conntrack-Cache-Hochwasser korrekt nachhalten

Go441 ergänzt die in Go440 eingeführte Kapazitätsfreigabe um die
Berücksichtigung der Map-Vorallokation beim Start einer Staging-Generation.
Wenn `spare.entries` neu erzeugt wird, verwendet `make(map, r.cache.count)`
die Anzahl der bisherigen aktiven Einträge als Bucket-Hinweis. Dieser
Allokationshinweis wird jetzt ebenfalls in `highWaterCount` übernommen.

Ohne diese Erfassung konnte eine Generation mit z. B. 1.000 Live-Einträgen
eine Map mit einem vorherigen 3.000er-Kapazitätshinweis behalten. Da 1.000
unterhalb der bisherigen Mindest-Hochwasserschwelle lag, wurde diese
Vorallokation bei einem späteren Rückgang nicht zuverlässig freigegeben.

Die neue Regression durchläuft 3.000 → 1.000 → 256 → 64 Einträge. Sie prüft,
dass der Kapazitätshinweis in den Hochwasserzähler eingeht, die Generation
bei einem späteren Vierfach-Rückgang ihre Map-/Slice-Referenzen abgibt und
die verbleibenden aktiven Einträge intakt bleiben. Die vorhandenen Go440-
Regressionsfälle für einen 4.096→32-Abbau und für moderate 512→400-
Schwankungen bleiben unverändert.

Öffentliche `Flow`-Felder, Conntrack-Parsing, NAT-/Reply-Semantik, DPI-
Erkennung, persistierte Map-Formate und Aggregator-Schnittstellen werden
nicht verändert. `VERSION` und OpenWrt-Paketversion sind auf 441 gesetzt.
