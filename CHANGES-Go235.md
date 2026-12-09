# Go235 – ash-Diagnose bei fehlgeschlagener Downloader-Stderr-Umleitung

## Gefundener Unterschied

`trafficchart-domains-update::fetch()` leitet den stderr-Strom jedes
Downloader-Aufrufs mit `2>"$one"` nach `fetch.one` um. Scheitert bereits diese
Shell-Umleitung (beispielsweise weil `fetch.one` durch ein Verzeichnis ersetzt
wurde), startet ash den Downloader nicht, setzt den Aufrufstatus auf Fehler
und setzt den Retry-/Fallback-Ablauf fort. ash schreibt dabei die Diagnose

`ash: can't create <fetch.one>: Is a directory`

auf stderr. Go öffnete `fetch.one` zwar ebenfalls vor dem Downloader und
verhinderte dadurch dessen Ausführung, verwarf aber den Open-Fehler still. Die
finale `fetch_note()`-Meldung stimmte dadurch nicht vollständig mit dem
Originalprozess-Output überein.

## Korrektur

- Fehlgeschlagene `fetch.one`-Öffnungen erzeugen jetzt eine ash-kompatible
  `can't create`-Diagnose auf dem vererbten stderr.
- Der Downloader wird weiterhin nicht gestartet, wenn seine stderr-Umleitung
  fehlschlägt.
- Retry-Zähler, `sleep 2`, Tool-Fallback-Reihenfolge und `fetch_note()` bleiben
  unverändert.
- Übliche Linux-Fehlerursachen (`EISDIR`, `ENOTDIR`, `ENOENT`, `EACCES`/`EPERM`,
  `ENOSPC`, `EROFS`) werden mit der ash-üblichen Textform ausgegeben.

## Regressionstest

`TestDomainFetcherReportsDownloaderRedirectFailureLikeShell` erstellt
absichtlich ein Verzeichnis anstelle von `fetch.one`, führt die extrahierte
Originalfunktion unter BusyBox-ash aus und vergleicht mit Go:

- Exitstatus (Fehler),
- die `ash: can't create`-Diagnose und abschließende `fetch_note()`-Meldung,
- dass der Downloader in beiden Implementierungen nicht ausgeführt wird,
- den Inhalt von `fetch.detail`.

Der Test schlug vor dem Fix fehl: Go gab nur die abschließende Fetch-Diagnose
aus, BusyBox zusätzlich die `ash: can't create ...`-Meldung. Nach dem Fix
besteht der bytegenaue Vergleich (temporäre Pfadpräfixe normalisiert).
