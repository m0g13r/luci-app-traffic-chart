# Go196 – L2-Kalibrierungs-Persistenz bei fehlender lokaler Datei

Go196 korrigiert die Fehlersemantik des L2-Kalibrierungs-Mirrors. Wenn im
Arbeitsspeicher bereits automatische Kalibrierungsdaten vorhanden sind, aber
die lokale `l2.cal` fehlt oder nicht lesbar ist, muss der Ziel-Write wie im
Shell-Original fehlschlagen. `persist_flush_one()` behandelt den
Kalibrierungs-Mirror als Teil des Ziel-Schreibvorgangs: Ein fehlgeschlagenes
`replace` trennt das Ziel, setzt `state=err`/`why=fs` und plant den normalen
60-Sekunden-Write-Retry.

Go hat den Mirror bisher bei fehlender lokaler Datei still übersprungen und
konnte damit das Ziel trotz nicht persistierter Kalibrierung als `ok`
melden. `mirrorCalibration()` ruft den nativen `replace`-Pfad jetzt auch in
diesem Fall auf und propagiert den Fehler wie die AWK-Implementierung.

Differentialtest: `TestMissingLocalCalibrationMirrorFailsLikeShippedBusyBoxAWK`.
Er fuehrt die aus `trafficchart-agg` extrahierte `persist_flush_one()`-Funktion
unter BusyBox-AWK aus und vergleicht den finalen Attach-/Retry-Zustand mit dem
Go-Pfad. Der Test wurde zusaetzlich gegen die vorherige Go-Implementierung
ausgefuehrt und reproduzierte dort den Fehler (`attached=true`, `state=ok`).

## Verifikation

- History-/Persistence-/Calibration-Testfilter: bestanden.
- Neuer BusyBox-Differentialtest mit Race Detector: bestanden.
- `go test ./cmd/trafficchartd -count=1`: bestanden.
- `go vet ./...`: bestanden.
- `go build ./...`: bestanden.
- `go test ./... -run '^$' -count=1` (Kompilierung aller Testpakete): bestanden.
- `make verify-layout`: bestanden.
- `sh -n ../openwrt/trafficchart`: bestanden.
- gofmt fuer geaenderte Go-Dateien: bestanden.

Der breite History-/Persistence-Race-Filter ueberschritt das Fuenf-Minuten-Limit
und ist nicht bestaetigt. Die vollstaendige `go test ./...`-Suite, Cross-Builds
und reale OpenWrt-/NSS-Hardwaretests wurden fuer Go196 nicht abgeschlossen.
Go196 ist ein weiterer Paritaetsschritt, keine vollstaendige 1:1-Abnahme.
