# Go161 – History-Wanduhr und `wall_refresh()`-Gating

Go161 portiert den History-relevanten Teil von `wall_refresh()` aus dem
unveraenderten `trafficchart-agg`. Ziel ist nicht nur ein plausibler Unix-
Zeitstempel, sondern dieselbe gecachte Beziehung zwischen Uptime und
Echtzeit, dieselbe Refresh-Frequenz und dieselbe Sperre gegen rueckwaerts
springende Systemuhren.

## Portierte Semantik

- `InitHistoryWallClock()` bildet den Startup-Ablauf ab: Die History-
  Uptime-Marker werden unmittelbar vor dem ersten Wall-Refresh gesetzt;
  anschliessend werden wiederhergestellte History-Zeilen geladen und der
  High-Water-Zeitstempel `last_t` ermittelt. Der erste `wall_ok`-Wert wird
  dabei wie im AWK-Startablauf noch gegen das vorherige `last_t == 0`
  bestimmt; der geladene High-Water-Wert wird beim naechsten geplanten
  Refresh wirksam.
- Die Wanduhrbeziehung wird aus ganzzahligem `date +%s` und der ersten
  `/proc/uptime`-Centisekunde gebildet. Der lokale UTC-Offset wird zusammen
  mit dem Offset gecacht. `wall_ep()`-Zeitstempel werden auf ganze Sekunden
  gerundet.
- Bei zuvor gueltiger Uhr wird alle 60 Sekunden aktualisiert. Ist die Uhr
  unplausibel oder wegen `epoch < last_t` blockiert, erfolgt der naechste
  Versuch nach 15 Sekunden.
- Ein Refresh mit plausibler Zeit entfernt History-Zeilen, die mehr als
  fuenf Sekunden in der Zukunft liegen, und berechnet `last_t` aus den
  verbleibenden Zeilen neu. History-Abschluesse bleiben gesperrt, solange
  `epoch < last_t` gilt.
- Die 5-Minuten-Uptime-Dauer beginnt bereits beim Daemonstart, auch wenn
  die Echtzeituhr noch vor NTP liegt. Wird die Uhr spaeter gueltig, wird
  ein bereits faelliger 5-Minuten-Bucket sofort geschlossen. Stunden- und
  Tages-Bucket-Schluessel werden beim ersten gueltigen History-Tick gesetzt,
  nicht rueckwirkend geschlossen.
- Shutdown und Memory-Restart erzwingen wie `hist_final()` einen Wall-Refresh.
  Partielle History-Buckets werden nur geschrieben, wenn die aktualisierte
  Uhr gueltig und nicht hinter `last_t` liegt.

## Implementierung und Regressionen

Die Runtime-Einstiegspunkte liegen in `cmd/trafficchartd/main.go`:
Der initiale Wall-Refresh erfolgt vor `InitPersistence()` und damit vor dem
Attach der externen Archive. Ein anschliessendes `persist_merge()` aktualisiert
`last_t`, ohne die bereits bestimmte initiale `wall_ok`-Entscheidung
rueckwirkend zu aendern. Maintenance nutzt `TickHistoryAt()` und
Shutdown/Restart nutzen `CloseAllHistoryAt()`.
Die gecachte Uhr und das History-Gating liegen in
`internal/traffic/history.go`. Persistenzziele aktualisieren `last_t` nach
spaeterem Attach ebenfalls.

Neue Tests in `history_wall_parity_test.go` pruefen:

- 60-s-/15-s-Refresh-Cadence und Blockierung bei Rueckwaertssprung;
- Future-Pruning und Neuberechnung von `last_t`;
- Startup-Reihenfolge `wall_refresh()` vor History-Load und Persistenz-Attach;
- Persistenz-Attach aktualisiert `last_t` fuer den naechsten Refresh;
- gecachten Zeitzonenoffset bis zum naechsten Refresh;
- Startup-Uptime-Marker fuer alle drei Bucket-Aufloesungen.

Der bestehende NTP-Anlauftest prueft ausserdem den sofortigen Abschluss des
bereits sechs Minuten alten 5-Minuten-Buckets nach Freigabe der Uhr.

## Verifikation

Bestanden:

- gezielte History-, Proxy-Warm-up- und Redirect-Regressionen;
- dieselbe fokussierte Testgruppe mit `-race`;
- `go test ./cmd/trafficchartd -count=1`;
- `go vet ./...`;
- `make verify-layout` und `sh -n ../openwrt/trafficchart`;
- statische Linux-Cross-Builds fuer amd64 und arm64.

Nicht abgeschlossen: `go test -p 1 ./internal/traffic -count=1 -timeout=240s`
ueberschritt das aeussere Ausfuehrungslimit. Der vollstaendige Paketlauf wird
nicht als bestanden ausgewiesen. Keine realen OpenWrt-/Qualcomm-NSS-
Hardwaretests.

## Noch offene Paritaet

Go161 portiert das `wall_refresh()`-Verhalten fuer History-Buckets. Das
AWK-Original bildet im aeusseren Loop zusaetzlich `epoch_now` aus derselben
gecachten Wanduhr und verwendet diesen Wert fuer Ablauf-/Freshness-Pruefungen
von DNS-, SNI- und RDNS-Daten. Die entsprechenden Go-Map-Reader und
Runtime-Ablaufpfade verwenden noch nicht durchgaengig diesen gemeinsamen
gecacheten `epoch_now`. Das ist eine separate offene Portierungsluecke.

Damit ist Go161 keine vollstaendige funktionale 1:1-Abnahme. Externe
Aggregator-Seed-Abdeckung und reale Zielhardware bleiben ebenfalls offen.
