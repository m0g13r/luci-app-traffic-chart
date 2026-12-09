# Go191 – History-JSONL-Zeilengrenzen und Persistence-Restore-Differential

Go191 setzt die 1:1-Portierung im Persistence-/History-Pfad fort. Es korrigiert
zwei konkrete Paritaetsluecken und erweitert den Vergleich gegen das ausgelieferte
BusyBox-Shell-Original.

## JSONL-Validierung ohne Whitespace-Normalisierung

Der Go-Reader fuer persistierte History-JSONL-Zeilen hat Datensaetze bisher vor
der Validierung getrimmt und leere Zeilen uebersprungen. Das weicht vom
Originalaggregator ab: `getline()` entfernt nur den Zeilenumbruch; anschliessend
muss der unveraenderte Datensatz `hist_valid()` bestehen. Fuehrende oder
nachgestellte JSON-Leerzeichen, Leerzeilen sowie ein `\r` aus CRLF-Zeilen
markieren das Archiv als beschaedigt und loesen den vorgesehenen
Reparatur-/Kompaktierungspfad aus. Go `bufio.Scanner` entfernte bisher bei
CRLF sowohl `\r` als auch `\n`; damit wurde ein im Original ungueltiger
Datensatz faelschlich akzeptiert.

Go191 liest deshalb mit `bufio.Reader.ReadBytes('\n')` und entfernt exakt nur
LF. Das behaelt CR-Zeichen bytegetreu und vermeidet ausserdem das kuenstliche
4-MiB-Tokenlimit von `Scanner`. Bei jeder ungueltigen Zeile wird `bad=true`
gesetzt. Ein neuer Differentialtest extrahiert
`hist_map_valid()`, `rel_strip()`, `hist_t()` und `hist_valid()` aus dem
mitgelieferten `trafficchart-agg`, fuehrt sie unter BusyBox-AWK aus und vergleicht
die Entscheidungen mit dem produktiven Go-Reader. Die fuenf Fixtures (gueltig,
Whitespace-Praefix, Whitespace-Suffix, Leerzeile, CRLF mit erhaltenem CR)
stimmen ueberein.

## Persistence mit konfiguriertem Ziel: Restore-Pfad

Neu ist `TestAggregatorSeedPersistenceRestoreMatchesShippedTrafficchartAggUnderBusyBox`.
Er startet den ausgelieferten Aggregator samt unveraendertem
`trafficchart-persist-exec` unter BusyBox und vergleicht ihn mit dem Go-Aggregator.
Die Test-Harness leitet ausschliesslich den fest verdrahteten Helper-Pfad auf
einen temporaeren Wrapper um; sie installiert nichts im Host-Dateisystem.

Beide Implementierungen lesen dasselbe konfigurierte Ziel unter `/tmp/mnt` mit
vorhandenen `history-5m.jsonl`, `history-1h.jsonl` und `history-1d.jsonl`-Archiven.
Die daraus wiederhergestellten Go-History-Dateien (`history.json`,
`history_1h.json`, `history_1d.json`) werden inhaltlich mit dem Shell-Ergebnis
verglichen. Damit ist der **Start-/Restore-Pfad fuer ein konfiguriertes
Persistenzziel** nun differential getestet.

Nicht belegt sind damit ein vollstaendiger Schreib-/Flush-/Retry-Zyklus mit
konfiguriertem Ziel, Fehler-/Unmount-/Remount-Faelle, alle Kombinationen der
Zielkonfiguration oder reale Dateisystem-/OpenWrt-Hardwarebedingungen. Diese
bleiben Teil der weiteren Portierung.

## Verifikation

- `TestPersistedHistoryJSONLLineBoundariesMatchShippedBusyBoxAWK`
- `TestHistoryArchiveValidationMatchesShippedBusyBoxAWK`
- `go test ./internal/traffic -run 'History|Persistence|Persist' -count=1`
- Drei gezielte BusyBox-Differentialtests sowie dieselben drei Tests mit `-race`
- `go test ./cmd/trafficchartd -count=1`
- `go vet ./internal/traffic ./cmd/trafficchartd`
- `make verify-layout` und `sh -n ../openwrt/trafficchart`

Nicht als bestanden ausgewiesen: `go test ./... -count=1` und `go vet ./...`.
Die volle Projekttestsuite ueberschritt das aeussere Zeitlimit; der kombinierte
projektweite Vet-Lauf wurde ebenfalls nicht innerhalb des Zeitlimits beendet.

Go191 ist ein weiterer Paritaetsschritt, **keine Abnahme vollstaendiger
funktionaler 1:1-Paritaet**.
