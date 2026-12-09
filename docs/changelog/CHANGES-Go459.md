# Go459 – Kalenderzeitbasierte Year-History-Retention

Paketversion: `1.2.1-r14`.

## Befund

`hist_day_keep` begrenzte bislang die Anzahl der Zeilen in `history_1d.json`.
Da ein sauberer Daemon-Stopp einen Teil-Tages-Bucket schreibt, verbrauchten
mehrere Neustarts innerhalb desselben Tages mehrere Retention-Einträge. Die
Jahresansicht konnte damit deutlich vor 365 Kalendertagen abgeschnitten werden.

Die bereitgestellte Router-Datei enthielt 115 Buckets über 20,2469 Tage, mit
bis zu 21 Buckets an einem Kalendertag. Die alte 400-Datensatz-Grenze hätte bei
gleichbleibender mittlerer Dichte von 5,68 Buckets/Tag rund 70,4 Tage abgedeckt.

## Änderung

- `hist_day_keep` bedeutet jetzt lokale Kalendertage (Standard 400).
- Die Altersgrenze wird aus dem lokalen Datum des neuesten Buckets und
  `AddDate(0, 0, -(keepDays-1))` berechnet. DST-Tage werden daher als
  Kalendertage und nicht als starre 24-Stunden-Dauer behandelt.
- Teil-Tages-Buckets bleiben einzeln mit ihren ursprünglichen `t`-/`dt`-Werten
  erhalten. Sie werden ausdrücklich nicht zu einem künstlichen Intervall
  zusammengezogen, weil LuCI mit diesen Zeitgrenzen Diagrammspalten und
  Betriebslücken berechnet.
- Eine unabhängige Sicherheitsgrenze begrenzt die Runtime-Datei auf maximal
  9.999 geschlossene Buckets und 32 MiB (plus höchstens ein offener Snapshot in der RPC-Antwort). Werden diese Grenzen erreicht, werden die ältesten
  Buckets verworfen und eine Logmeldung ausgegeben. In diesem Extremfall kann
  die effektive Kalenderabdeckung kürzer als der eingestellte Zeitraum sein.
- Der LuCI-Loader kann bis zu 10.000 Buckets abrufen und die Hilfetexte nennen
  beide Sicherheitsgrenzen.
- Das Persistence-Tracking wird über die beim Trimmen zurückgegebenen
  Zeitstempel wie bisher synchronisiert.

## Datenkompatibilität

Das JSON-Schema der einzelnen History-Datensätze bleibt unverändert. Bestehende
History-Dateien werden beim nächsten Schreiben nach der neuen Kalendergrenze
und den Sicherheitsschwellen bereinigt; beim Upgrade erfolgt kein Reset. Alte
`(other)`-Summen können weiterhin nicht in ihre früheren Einzelidentitäten
zerlegt werden.

## Tests

- 400 Kalendertage mit drei Teil-Buckets je Tag bleiben erhalten (mehr als 400
  Datensätze); der Datensatz außerhalb des Kalenderrandes wird entfernt.
- Bucketanzahl- und Bytebudget werden unabhängig geprüft.
- DST-Kalendertag (Europe/Berlin, 23-Stunden-Tag) wird über lokale Mitternacht
  berechnet.
- Year-Chart-Ladegrenze und LuCI-Beschreibung werden gegen die Backend-Caps
  geprüft.

Noch ausstehend bleiben OpenWrt-Hardwaretests und ein langfristiger Lauf mit
hoher Neustart-/Kardinalitätslast.
