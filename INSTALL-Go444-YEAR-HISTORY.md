# Go444 – Installation und Verhalten der Jahres-History

## Paket

- Paketversion: `1.2.1-r1`
- Upgrade-Pfad: neuer als `1.2.0-r1`
- Go-Daemon: unverändert gegenüber Go443

Das passende IPK für die Router-Architektur mit dem Paketnamen
`luci-app-traffic-chart_1.2.1-1_<architecture>.ipk` über denselben
Installationsweg wie bisher aktualisieren. Nicht die Architektur eines anderen
Routers verwenden.

## Verhalten

Nur die Jahres-History (`365d`) zeigt 24 eigene Serien. 24h, Woche und Monat
bleiben bei 8. Alle nicht einzeln dargestellten Schlüssel werden weiterhin
unter `Other` zusammengefasst.

Es ist kein Löschen, Zurücksetzen oder manuelles Bearbeiten von
`history_1d.json` erforderlich. Bereits gespeicherte `(other)`-Summen enthalten
keine Information mehr über ihre ursprünglichen Einzelmitglieder und bleiben
daher zusammengefasst.
