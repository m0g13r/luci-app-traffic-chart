# Go195 – Persistence-Wiederanlauf und Pending-Zaehler bei Teilfehlern

Go195 setzt die differentielle Persistence-Portierung fort und korrigiert zwei
Fehler, die erst bei Wiederanlauf nach fehlgeschlagenen Schreibvorgaengen bzw.
bei einem Fehler mitten in einem Mehr-Tier-Flush sichtbar werden.

## Ausstehende Konfliktkompaktierung bleibt ueber Re-Attach erhalten

Der ausgelieferte `trafficchart-agg` loescht `pconflict[i,T]` in
`persist_attach1()` absichtlich nicht. Der Marker bleibt bis zu einer
erfolgreichen `replace`-Operation erhalten. Das ist noetig, wenn ein zuvor
erkannter Konflikt eine Kompaktierung verlangt hat, der erste Schreibversuch
aber fehlschlug und der konfliktbehaftete Runtime-Datensatz vor dem naechsten
Attach aus dem `HistoryKeep`-Fenster fiel. Ein erneuter Archivvergleich findet
dann moeglicherweise keinen Zeitstempelkonflikt mehr; die alte Archivzeile muss
trotzdem durch eine Kompaktierung entfernt werden.

Go hatte den Marker beim Attach zurueckgesetzt. Der Attach-Pfad bewahrt ihn
jetzt und kombiniert ihn mit neu erkannten Konflikten. Erst ein erfolgreiches
kompaktes Replace loescht den Marker, wie im Shell-Original.

Differentialtest: `TestPersistenceAttachPreservesPendingConflictCompactionLikeShippedAWK`
fuert die unveraenderte `persist_attach1()`-Funktion unter BusyBox-AWK aus und
prueft zusaetzlich, dass Go nach dem Re-Attach das alte Archiv wirklich durch
die aktuelle Runtime-History ersetzt.

## Pending-Zaehler nach Teilfehlern ueber alle Tiers neu berechnen

`persist_flush_one()` beendet den Schreibdurchlauf eines Ziels beim ersten
Tierfehler. `persist_count()` zaehlt danach trotzdem alle ungespeicherten
Runtime-Buckets ueber alle aktivierten Tiers; spaeter im Flush nicht erreichte
Tiers bleiben damit korrekt als `pending` sichtbar. Go hatte nur die bis zum
Fehler erreichten Tiers aktualisiert und konnte deshalb den LuCI-Pending-Wert
unterschaetzen.

Go zaehlt nach Attach-Fehlern und nach Mount-/Flush-Fehlern jetzt alle drei
History-Tiers fuer alle Ziele anhand der aktuellen Runtime-Mirrors und
`savedTime`-Marker neu. Bereits erfolgreich geschriebene Tiers bleiben dabei
auf null pending; nicht erreichte Tiers werden korrekt mitgezaehlt.

Differentialtest: `TestPersistencePartialTierFailureRecountsAllPendingLikeShippedAWK`
vergleicht einen Fehler im 1h-Tier nach erfolgreichem 5m-Append mit den
unveraenderten AWK-Funktionen `persist_flush_one()` und `persist_count()`.

## Verifikation

Bestanden:

- History-/Persistence-Testfilter: `go test ./internal/traffic -run 'History|Persistence|Persist' -count=1`
- beide neuen Differentialtests einzeln und zusammen mit Race Detector
- Daemon-Pakettests: `go test ./cmd/trafficchartd -count=1`
- Testkompilierung aller Pakete: `go test ./... -run '^$' -count=1`
- `go vet ./internal/traffic ./cmd/trafficchartd`
- `go build ./...`
- statische Linux-Cross-Builds: amd64, arm64, armv7 und MIPSLE-softfloat
- `make verify-layout`, Init-Shellsyntax und gofmt

Nicht als bestanden ausgewiesen: `go test ./... -count=1` ueberschritt das
Fuenf-Minuten-Limit. Reale OpenWrt-/USB-/NAS-/Router-Hardwaretests und eine
vollstaendige 1:1-Abnahme bleiben offen.
