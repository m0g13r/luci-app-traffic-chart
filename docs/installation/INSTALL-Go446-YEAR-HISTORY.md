# Go446 – Installation und Jahres-History

- Paketversion: `1.2.1-r1` (unverändert).
- Backend und LuCI müssen gemeinsam aktualisiert werden.

Die installierte LuCI-Datei ist `openwrt/traffic_chart.js`. Sie zeigt in der Jahresansicht die **globalen Top 24** Apps, Geräte oder Ziele als einzelne Serien. Alle weiteren Einträge werden in `Other` summiert. 24-Stunden-, Wochen- und Monatsansicht bleiben bei jeweils **Top 8** plus `Other`.

Die Tages-Buckets speichern mit Go445 alle Schlüssel, die im begrenzten Tages-Akkumulator vorhanden sind. Die Jahres-Rangfolge wird über diese Tageswerte gebildet, bevor die Anzeige auf 24 Serien begrenzt wird.

Bereits gespeicherte `(other)`-Summen können nicht nachträglich aufgesplittet werden. Dasselbe gilt für Werte, die schon vor dem Speichern durch Backend-Akkumulatorgrenzen zusammengefasst wurden. Neue Tages-Buckets bewahren die im Tages-Akkumulator verfügbaren Einzel-Schlüssel.
