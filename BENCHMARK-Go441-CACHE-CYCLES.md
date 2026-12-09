# Go441 – Prüfung wiederholter Conntrack-Cache-Lastwechsel

## Prüfziel

Go441 untersucht nicht Prozess-RSS oder Router-RAM, sondern die vom
Conntrack-Cache noch referenzierten Maps und Backing-Arrays nach wechselnder
Tabellengröße. Die neue Prüfung schließt eine Lücke der Go440-Hochwasser-
Erkennung: Eine neu angelegte Staging-Map kann mit `r.cache.count` vorallokiert
werden, obwohl die daraus entstehende Generation erheblich kleiner ausfällt.

## Reproduzierter Lastverlauf

| Schritt | Live-Einträge | Erwartete Cache-Aktion |
|---|---:|---|
| Ausgangsgeneration | 3.000 | Bestehende aktive Map/Slices |
| 1 | 1.000 | Neue Staging-Map erhält 3.000er-Hinweis; Hochwasser wird erfasst |
| 2 | 256 | Vierfach-Schwelle wird unterschritten; alte 1.000er-Generation gibt Map/Slices frei |
| 3 | 64 | Kleine aktive Generation bleibt vollständig lesbar |

Die Regression prüft Counts und Referenzen unmittelbar. Das ist ein struktureller
Speicher-Retentionstest und keine Messung der Laufzeit-Heaps, Garbage-Collection,
RSS, physischem RAM oder R7800-Hardware.

## Ergebnisinterpretation

Der wesentliche Effekt ist die korrekte Erfassung der Map-Kapazität, die über
den `make(map, hint)`-Parameter angefordert wurde. Ein pauschaler CPU-Gewinn
oder eine feste Byte-Ersparnis wird daraus nicht abgeleitet.
