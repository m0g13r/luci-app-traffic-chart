# Go445 – vollständige Kandidaten in Tages-History

## Behobener Fehler

Die bisherige 365-Tage-Ansicht konnte nur Einträge summieren, die vorher in jedem einzelnen Tages-Bucket gespeichert worden waren. Go426 begrenzte diese gespeicherten Tages-Kandidaten auf 64 Apps/Ziele und 32 Geräte. Alles darüber wurde schon beim Tagesabschluss unwiederbringlich als `(other)` gespeichert. Go444 erhöhte nur die Anzahl der global sichtbaren Jahres-Serien auf 24; dadurch wurde der Datenverlust in den Tages-Buckets nicht behoben.

## Änderung

1. `history_1d.json` speichert jetzt alle Einträge, die im jeweiligen Tages-Akkumulator vorhanden sind, statt vorzeitig auf 64/32/64 zu kürzen.
2. Die Eingabemengen bleiben durch die vorhandenen Laufzeitgrenzen beschränkt: `APP_MAX`, 256 Geräte-Schlüssel und `HOST_MAX`. Die stündliche und 5-Minuten-History behalten ihr bisheriges Top-K-Verhalten.
3. Die Jahresansicht zeigt die globalen Top 64 einzeln. Andere Zeiträume bleiben bei 8 Serien.
4. Bereits vorhandene `(other)`-Summen können nicht rückwirkend in ihre ursprünglichen Namen zerlegt werden. Neue Tages-Buckets enthalten die vollständigen noch verfügbaren Einzel-Schlüssel; die Jahresansicht verbessert sich daher mit jedem neu geschriebenen Tages-Bucket. Die History wird nicht automatisch gelöscht.
5. Paketversion bleibt unverändert auf `1.2.1-r1`.

## Regressionen

- Go-Test: 80 Einträge je Dimension bleiben im Tages-Bucket vollständig einzeln erhalten; Stunden-Buckets behalten ihre alten Grenzen.
- JavaScript-Test: Jahresansicht 64 Serien, übrige Zeiträume 8 Serien.
