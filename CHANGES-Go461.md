# Go461 – Fehlende Host-Bytes älterer Tages-Buckets als Other anzeigen

Paketversion: `1.2.1-r16`.

## Befund in der echten Router-History

Die Abnahme von Go460 prüfte, dass Top-24 plus Chart-Other die Summe der
gespeicherten `h`-Map ergibt. Sie prüfte noch nicht, ob die gespeicherte `h`-Map die Bucket-Gesamtzähler `in`/`out` vollständig abdeckt. In der hochgeladenen
`history_1d.json` gibt es zehn ältere Buckets vom 20.11.2026 ohne `(other)`-Zeile
und mit nur 4 bzw. 12 gespeicherten Hostnamen. In diesen Buckets ist die Summe
der Host-Zeilen kleiner als die top-level Bucket-Zähler.

Über die zehn Buckets fehlen in der Host-Dimension 3.904.699.932 In-Bytes und
52.104.981 Out-Bytes. Die Device-Dimension entspricht in diesen Buckets den
Bucket-Gesamtzählern; die App-Dimension liegt nur um kleine Rundungsdifferenzen
darunter. Die betroffenen älteren App-Zeilen enthalten keine per-App-Ziel-Details,
daher lassen sich die fehlenden Hostnamen nicht verlustfrei rekonstruieren.

## Korrektur

`openwrt/traffic_chart.js` verwendet in beiden Aggregationspfaden
(`cols[].src` und der globalen Top-K-Rangliste) nun `historyBucketSource()`. Für
die Host-Dimension summiert der Helper die gespeicherten Host-Zeilen und
vergleicht sie mit den top-level `in`/`out`-Zählern des Buckets. Eine positive
Differenz wird zu einem synthetischen `(other)` addiert. Existiert bereits ein
Backend-`(other)`, wird die Differenz hinzuaddiert; gespeicherte JSON-Buckets
werden nicht mutiert. Für Apps und Geräte erfolgt keine solche Anpassung. Wenn
die gespeicherten Host-Zeilen bereits größer als die Bucket-Gesamtzähler sind,
wird kein negativer Korrekturwert angewendet.

## Exakte Abnahme mit der hochgeladenen Datei

- Top-level Bucket-Gesamt: 2.150.032.750.378 In-Bytes und 34.239.302.593
  Out-Bytes.
- Ursprüngliche gespeicherte `h`-Zeilen: 2.146.128.050.446 In-Bytes und
  34.187.197.612 Out-Bytes.
- Synthetisches Other aus fehlenden Host-Restwerten: 3.904.699.932 In-Bytes und
  52.104.981 Out-Bytes.
- Nach Korrektur stimmt die Host-Dimension exakt mit den top-level
  Bucket-Zählern überein.
- Für `both`: sichtbare Top-24: 866.124.027.760 In-Bytes und 15.347.747.433
  Out-Bytes; Chart-Other: 1.283.908.722.618 In-Bytes und 18.891.555.160
  Out-Bytes. Beide zusammen ergeben exakt den Bucket-Gesamtwert.
- Chart-Other-Anteil im `both`-Modus: 59,64 %.

## Regressionen

- `go/scripts/test-history-year-topk.js` lädt den realen Helper aus der installierten
  LuCI-Quelle und prüft fehlenden Rest, vorhandenes Backend-Other, Nicht-Mutation,
  Isolation von Apps/Geräten sowie den Überlauf-Fall ohne negative Korrektur.
- `go/scripts/test-history-year-acceptance.js` verwendet denselben aus der
  installierten LuCI-Datei extrahierten Helper und prüft alle echten Buckets,
  den Kalender-Zeitraum, Top-24 für In/Out/Both und die Host-Gesamtbilanz.

## Grenzen

Der Fix stellt nur den nicht zugeordneten Byte-Rest als Other dar. Er rekonstruiert
keine alten Hostnamen. Bereits als Backend-`(other)` gespeicherte Daten bleiben
aggregiert. Wenn eine alte Host-Map mehr Bytes als die top-level Bucket-Zähler
enthält, wird sie nicht nach unten korrigiert, damit keine negativen Werte oder
willkürlichen Kürzungen entstehen.
