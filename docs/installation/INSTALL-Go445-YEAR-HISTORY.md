# Go445 – Installation und Jahres-History

- Paketversion: `1.2.1-r1` (unverändert).
- Backend und LuCI müssen gemeinsam aktualisiert werden.
- `history_1d.json` wird nicht gelöscht oder zurückgesetzt.

Nach dem Update speichert jeder neue Tages-Bucket alle Einträge des begrenzten Tages-Akkumulators. Die Jahresansicht zeigt die 64 global größten Einträge separat. Die 5-Minuten- und Stunden-History sowie deren bisherige Grenzen bleiben unverändert.

**Wichtig zu bestehenden Daten:** `(other)`-Werte aus bereits geschriebenen Tages-Buckets enthalten keine Liste ihrer ursprünglichen Einzelwerte. Diese alten Werte lassen sich nicht rekonstruieren und bleiben in der Jahresansicht unter `Other`. Mit jedem neu geschriebenen Tages-Bucket fließen jedoch vollständige Einzelwerte in die Jahresauswertung ein. Die Ansicht wird schrittweise genauer; ein Zurücksetzen der History ist dafür nicht erforderlich.

Die Laufzeitgrenzen `APP_MAX`, 256 Geräte-Schlüssel und `HOST_MAX` gelten weiterhin. Überschreitungen dieser Grenzen werden weiterhin vom Aggregator selbst unter `(other)` zusammengefasst.
