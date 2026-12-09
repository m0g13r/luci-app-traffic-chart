# Go194 – History-Trim und Persistence-Zeitstempelmarker

Go194 setzt die differentielle Persistence-Portierung fort und korrigiert die
Synchronisierung der pro Ziel gefuehrten Saved-Timestamp-Marker mit dem
begrenzten Runtime-History-Fenster.

## Attach/Merge: getrimmte Archivzeilen bleiben nicht als saved markiert

Das Shell-Original markiert beim `persist_merge()` zunaechst die gueltigen
Archivzeitstempel in `psv`. Das anschliessende `hist_trim()` entfernt jedoch
fuer jede aus dem Runtime-Fenster entfernte Zeile auch den entsprechenden
Zeitstempelmarker aus `psv`. Go hatte zuvor beim Attach alle Archivmarker
behalten, selbst wenn ein Teil der Zeilen direkt beim Merge wegen des
`HistoryKeep`-Limits aus der Runtime-History herausfiel.

`mergeHistoryRowsFromCurrent()` liefert nun die tatsaechlich erhaltenen Zeilen
zurueck. `attachHistoryTarget()` uebernimmt nur Marker fuer externe
Archivzeitstempel, die den Merge und das Keep-Limit ueberlebt haben. Die
physische Archivzeilenanzahl bleibt davon getrennt und wird weiterhin korrekt
gezaehlt.

## Laufendes History-Append: Marker fuer getrimmte Zeilen loeschen

`hist_close()` ruft nach jedem neuen Bucket `hist_trim()` auf. Das entfernt
Marker fuer alle getrimmten Zeitstempel bei allen Persistence-Zielen. Go hat
zwar das Runtime-JSON begrenzt, aber diese Saved-Marker bislang nicht entfernt.

`appendHistoryArrayWithTrim()` liefert jetzt die Zeitstempel der entfernten
Kopfzeilen zurueck. Beide produktiven History-Schreibpfade wenden diese
Entfernungen mit `forgetTrimmedPersistenceTimestamps()` auf alle Ziele an,
bevor der Pending-Status aktualisiert wird.

Auch die AWK-Semantik bei doppelten Zeitstempeln bleibt erhalten: Wird eine
Zeile mit Zeitstempel T entfernt, loescht `hist_trim()` den Marker T auch dann,
wenn eine weitere Zeile mit demselben Zeitstempel im Fenster verbleibt. Der
Go-Pfad uebernimmt die geloeschten Zeitstempel deshalb aus den tatsaechlich
entfernten Zeilen und prueft nicht nur, ob der Zeitstempel noch irgendwo im
resultierenden JSON vorkommt.

## Differentialtest

`TestPersistenceSavedTimestampMarkersFollowHistoryTrimLikeShippedAWK` fuehrt
die unveraenderte Originalfunktion `hist_trim()` unter BusyBox-AWK aus und
vergleicht sowohl Attach-Merge-Trimming als auch spaeteres Runtime-Trimming mit
der Go-Implementierung. Der Test umfasst auch den doppelten Zeitstempel, bei
dem der erste Record entfernt wird, der zweite aber verbleibt.

## Verifikation

Bestanden:

- `go test ./internal/traffic -run 'History|Persistence|Persist' -count=1`
- `go test ./internal/traffic -run '^TestPersistenceSavedTimestampMarkersFollowHistoryTrimLikeShippedAWK$' -count=1`
- `go test -race ./internal/traffic -run '^TestPersistenceSavedTimestampMarkersFollowHistoryTrimLikeShippedAWK$' -count=1`
- `go test ./cmd/trafficchartd -count=1`
- `go vet ./internal/traffic ./cmd/trafficchartd`
- `go build ./...`
- `make verify-layout`
- `sh -n ../openwrt/trafficchart`
- `gofmt` fuer alle geaenderten Go-Dateien

Nicht als bestanden ausgewiesen: vollstaendige `go test ./...`-Suite,
projektweiter Race-Lauf, Cross-Architektur-Builds und reale OpenWrt-/USB-/NAS-
Hardwareabnahme. Die vollstaendige funktionale 1:1-Paritaet ist weiterhin
nicht abgenommen.
