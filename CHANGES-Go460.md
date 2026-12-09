# Go460 – Kalender-Retention auch für Persistenz-Attach und Archiv-Merge

Paketversion: `1.2.1-r15`.

## Zweiter Befund nach Go459

Die normale Runtime-Schreibstrecke hatte `hist_day_keep` bereits als lokale
Kalendertage interpretiert. Beim Wiederherstellen eines externen Persistence-
Archivs rief `attachHistoryTargetWithWall()` jedoch weiterhin
`mergeHistoryRowsFromCurrent(..., historyKeep(2))` auf. Seit Go459 lieferte
`historyKeep(2)` den Tageswert 400; der generische Merge verstand diesen
Parameter aber als Anzahl physischer Datensätze. Damit wären beim Attach
weiterhin alle bis auf die letzten 400 Teil-Buckets abgeschnitten worden. Auch
der Kompaktierungs-Schwellwert hätte die Kalender-Tage fälschlich als
Datensatzgrenze verwendet.

## Korrektur

- Tier 2 verwendet beim Persistence-Attach jetzt einen eigenen Merge. Er
  vereinigt Archive und Runtime-Mirror anhand der Zeitstempel, bevorzugt bei
  Konflikten wie bisher den Runtime-Datensatz und wendet anschließend dieselbe
  lokale Kalender-Retention wie der normale Schreibpfad an.
- Teil-Tages-Intervalle bleiben getrennt und behalten `t`/`dt`.
- Dieselben unabhängigen Grenzen gelten auch beim Restore: 9.999 geschlossene
  Buckets und 32 MiB.
- Werden beim Attach alte oder überzählige Zeilen entfernt, wird das Persistence-
  Ziel als korrekturbedürftig markiert. Der nächste Flush ersetzt das externe
  JSONL-Archiv durch den tatsächlich erhaltenen Runtime-Mirror, statt die
  entfernten Datensätze dauerhaft im externen Archiv zu belassen.
- Die Persistence-Kompaktierung verwendet für Tier 2 jetzt die physische
  Bucket-Obergrenze und nicht die Zahl der Kalendertage. Die 5-Minuten- und
  Stunden-Tiers behalten ihre bisherigen Datensatz-Schwellwerte.

## Regressionen

- 400 Kalendertage mit drei Teil-Buckets je Tag werden aus einem externen
  JSONL-Archiv wiederhergestellt: 1.200 Intervalle bleiben im Runtime-File.
- Ein Bucket außerhalb des Kalenderfensters wird entfernt; der Attach markiert
  das externe Archiv zur Kompaktierung. Der anschließende Flush ersetzt das
  Archiv und hinterlässt exakt 1.200 Zeilen.
- Der tägliche Kompaktierungs-Schwellwert wird gegen 9.999 geschlossene Buckets
  statt 400 Kalendertage geprüft.
- Bei ungültiger Systemzeit bleiben zukünftige/noch nicht einordenbare
  Archivzeilen erhalten, bis `wall_ok` bestätigt ist.
- Gezielte Tests bestehen normal und unter `-race`.

## Einschränkungen

Die Datei- und RPC-Datensatzschemas bleiben unverändert. Bereits vor Go457 in
`(other)` zusammengefasste Identitäten werden nicht rekonstruiert. Die
Sicherheitsgrenzen können bei außergewöhnlicher Teil-Bucket-Frequenz oder
sehr großen Buckets weiterhin eine kürzere Kalenderabdeckung als 400 Tage
verursachen. Hardware- und Langzeittests auf dem realen Router bleiben offen.
