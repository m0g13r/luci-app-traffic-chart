# Go446 – Jahres-History: Top 24 plus Other

## Korrekte Anzeigegrenzen

Go445 erweitert die täglichen History-Buckets: Sie speichern alle Schlüssel, die im jeweiligen begrenzten Tages-Akkumulator vorhanden sind. Die Jahresansicht summiert diese täglichen Kandidaten über den ausgewählten Zeitraum und führt danach eine globale Rangliste.

## Verhalten der Diagramme

1. Die 365-Tage-Ansicht zeigt die **Top 24 Schlüssel mit dem höchsten Gesamtvolumen** als eigene Serien. Alle weiteren Schlüssel werden in einer gemeinsamen `Other`-Serie zusammengefasst.
2. Die 24-Stunden-, Wochen- und Monatsansichten zeigen weiterhin jeweils die **Top 8** als eigene Serien und fassen den Rest unter `Other` zusammen.
3. Die Begrenzung auf Top 24 ist eine Frontend-Anzeigegrenze. Sie ist unabhängig von der Speicherung der Tages-Buckets: Die Rangfolge wird aus den über den Zeitraum aufsummierten Tageswerten gebildet, nicht aus einer Aneinanderreihung bereits global abgeschnittener Tages-Top-24-Listen.
4. Bereits gespeicherte `(other)`-Summen sowie Einträge, die schon vor dem Speichern wegen der Backend-Akkumulatorgrenzen zusammengefasst wurden, können nicht in ursprüngliche Namen und Einzelzähler zerlegt werden.
5. Paketversion bleibt unverändert auf `1.2.1-r1`.

## Regressionen

- `go/scripts/test-history-year-topk.js` prüft die tatsächliche Paketquelle `openwrt/traffic_chart.js`: Jahresgrenze 24, Grenze 8 für die übrigen Zeiträume und die Zuordnung aller nicht einzeln dargestellten Schlüssel zur `Other`-Serie.
- Der Go-Regressionstest prüft die Speicherung der verfügbaren Tages-Kandidaten; die Stunden-Buckets behalten ihre bisherigen Grenzen.

## Installationshinweis

Backend und LuCI müssen gemeinsam aktualisiert werden. Die Paketquelle installiert `openwrt/traffic_chart.js`; `traffic-chart_original/traffic_chart.js` ist eine Referenzkopie und nicht die im OpenWrt-Paket installierte LuCI-Datei.
