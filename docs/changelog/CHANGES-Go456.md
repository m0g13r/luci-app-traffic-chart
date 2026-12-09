# Go456 – Jahres-History: voraggregiertes Other belegt keinen Top-Platz

Paketversion: `1.2.1-r11`.

## Fehler

Die LuCI-Jahresaggregation sortierte alle History-Schlüssel nach Volumen,
einschließlich des bereits voraggregierten Backend-Schlüssels `(other)`. Wenn
dessen kumuliertes Volumen hoch genug war, belegte er einen der 24 Top-Plätze.
Damit wurde nur eine statt 24 echte Apps/Geräte/Ziele separat angezeigt;
zusätzlich konnte eine zweite chart-seitige `Other`-Serie für die übrigen
Schlüssel erscheinen.

## Korrektur

- `(other)` wird vor der Top-K-Auswahl aus den Ranglisten-Kandidaten entfernt.
- Die Rangliste wählt bis zu 24 echte Namen für die Jahresansicht.
- Alle übrigen Schlüssel einschließlich des voraggregierten `(other)` werden
  gemeinsam in die chart-seitige `Other`-Serie eingerechnet.
- Die Grenzen bleiben 10 / 12 / 16 / 24 für 24h / Woche / Monat / Jahr.
- Backend-JSON-Schema, RPC-Vertrag und gespeicherte History-Dateien bleiben
  unverändert.

## Wichtige Einschränkung

Go456 kann die Namen/Anteile innerhalb einer bereits gespeicherten `(other)`-
Summe nicht rekonstruieren. Tages-Buckets, die vor den früheren History-
Kandidaten-Erweiterungen geschrieben wurden, bleiben daher teilweise unter
`Other`. Auch mit Go456 werden mehr als 24 benannte Kategorien in der
Jahresansicht weiterhin aggregiert.

## Regressionstest

`go/scripts/test-history-year-topk.js` prüft jetzt neben einem kleinen `(other)`-
Wert ausdrücklich den Fall, dass `(other)` mit Abstand das größte Volumen hat.
Die 24 Top-Plätze müssen trotzdem von 24 echten Namen belegt werden; `(other)`
muss in `Other` bleiben.
