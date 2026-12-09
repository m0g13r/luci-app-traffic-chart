# Traffic Chart Go backend – Go461 / Paket 1.2.1-r16

Die Jahres-History bewahrt alle Identitäten des separat begrenzten Tages-
Akkumulators (bis zu 1.024 Apps, Geräte und Ziele je Teil-Bucket). Die globale
Jahresrangliste bleibt Top 24; die wählbaren Kurzzeit-Top-K-Stufen 10/12/16/24 bleiben unverändert. Voraggregierte `(other)`-Werte werden nicht als
benannte Kandidaten gewertet.

Go460 bewahrt Teil-Tages-Intervalle getrennt und trimmt `history_1d.json` sowie externe Persistence-Restores nach 400 lokalen Kalendertagen (konfigurierbar über `hist_day_keep`). Der Archiv-Merge nutzt separate physische Bucket-/Byte-Grenzen statt die Tagesanzahl als Zeilenlimit zu missbrauchen. Zusätzliche
Sicherheitsgrenzen: 9.999 geschlossene Buckets und 32 MiB (plus höchstens ein offener Snapshot in der RPC-Antwort). Bei Erreichen einer Grenze kann
die tatsächliche Kalenderabdeckung kürzer sein. Der Year-Chart-Loader kann
alle 10.000 möglichen Buckets abrufen.

Go461 ergänzt für ältere Tages-Buckets ohne Host-Overflow-Zeile die positive
Differenz zwischen Bucket-Gesamtzählern und gespeicherten Host-Zeilen als
synthetisches `(other)` in der Jahresansicht. Bereits gespeicherte Hostnamen
werden nicht rekonstruiert.

Paketversion: `1.2.1-r16`. Siehe `CHANGES-Go461.md`.
