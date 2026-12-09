# Go449 – History-Top-K nach Zeitraum 10/12/16/24

Paketversion: `1.2.1-r4`.

## Anzeigegrenzen

Die History zeigt jetzt abhängig vom ausgewählten Zeitraum mehr Einträge pro Kategorie (Apps, Devices und Destinations):

| Zeitraum | Einzelne Top-Einträge | Rest |
|---|---:|---|
| 24 Stunden | 10 | `Other` |
| Woche | 12 | `Other` |
| Monat | 16 | `Other` |
| Jahr | 24 | `Other` |

Die Rangfolge wird weiterhin über den jeweils vollständig geladenen Zeitraum gebildet. Alle nicht einzeln dargestellten Schlüssel fließen in `Other` ein.

## Backend-Kandidatenpuffer

Damit die höheren Anzeigegrenzen nicht schon beim Schließen einzelner Buckets abgeschnitten werden, wurden die gespeicherten Kandidatenmengen pro Bucket vergrößert:

| Bucket | Apps | reguläre Devices | Warn-Devices zusätzlich | Destinations |
|---|---:|---:|---:|---:|
| 5 Minuten (24h-Ansicht) | 24 | 16 | bis zu 8 | 24 |
| 1 Stunde (Wochen-/Monatsansicht) | 32 | 24 | bis zu 8 | 32 |
| 1 Tag (Jahresansicht) | 64 | 32 | bis zu 8 | 64 |

Das sind Kandidatenpuffer pro Bucket, keine Zusage, dass jeder Schlüssel über beliebig viele Buckets einzeln gespeichert bleibt. Schlüssel außerhalb eines Bucket-Puffers bleiben wie bisher in dessen `Other`-Summe; bereits geschriebene History-Daten können nicht rückwirkend aufgeteilt werden.

## Umsetzung und Regressionstests

- LuCI wählt die Anzeigegrenze anhand der Bereichs-ID `24h`, `7d`, `30d` oder `365d`.
- Das Go-Backend verwendet getrennte Kandidatenlimits für 5m-, 1h- und 1d-Buckets.
- `history_year_topk_test.go` prüft die drei Backend-Puffer einschließlich `Other`.
- `test-history-year-topk.js` prüft die vier sichtbaren Top-K-Grenzen, die `Other`-Aggregation und die Release-Dokumentation.
- Live-Tabellenlimits (`APP_MAX`, Device- und `HOST_MAX`) bleiben unverändert.
