# Go184 – Domain-Watcher validiert den rohen Intervallwert wie BusyBox-Shell

Der ausgelieferte `trafficchart-domains-update` setzt `WATCH_INTERVAL` direkt aus
`TC_DOMAINS_CHECK_INTERVAL` und prueft den unveraenderten Wert mit dem Shell-
Pattern `''|*[!0-9]*|0`. Fuehrende oder nachgestellte Leerzeichen sind damit
ungueltig und fuehren zum Default von 21600 Sekunden.

Go183 verwendete in `parseDomainWatchInterval()` zuerst `strings.TrimSpace()`.
Dadurch akzeptierte Go beispielsweise `" 30"` und `"30 "` als 30 Sekunden,
waehrend das Original sechs Stunden einstellte. Der Fehler wurde vor dem Fix
mit einem BusyBox-Shell-Differentialtest fuer beide Faelle reproduziert.

## Aenderung

- `parseDomainWatchInterval()` validiert jetzt den rohen Environment-String.
- Keine Whitespace-Normalisierung vor der ASCII-Dezimalpruefung.
- Leere, signierte, eingebettete oder umgebende Whitespace-Werte folgen wie im
  Original dem Shell-Fallback auf sechs Stunden.
- Positive Dezimalwerte unter einer Minute und fuehrende Nullen bleiben gueltig.

## Differentialtests

`TestDomainWatchIntervalMatchesShippedBusyBoxShell` extrahiert die beiden
`WATCH_INTERVAL`-Zeilen direkt aus `traffic-chart_original/trafficchart-domains-update`
und fuehrt sie unter BusyBox `ash` aus. Zehn Faelle werden mit dem Go-Parser
verglichen: leer, normal, fuehrende Nullen, fuehrender/nachgestellter Space,
eingebetteter Tab/Newline, signierter Wert, null und Standardintervall.
Vor der Korrektur schlug der Test reproduzierbar fuer `" 30"` und `"30 "` fehl.
Nach Entfernung von `strings.TrimSpace()` bestehen alle zehn Faelle.

## Verifikation in dieser Revision

Bestanden:

- `TestDomainWatchIntervalMatchesLegacyValidation`;
- `TestDomainWatchIntervalMatchesShippedBusyBoxShell` (10/10);
- fokussierter Domain-Update-/YAML-/Publish-Testfilter;
- Watcher-/Domain-Update-Tests mit Race Detector;
- `go test ./internal/traffic -run '^$'` (Paket-/Testkompilierung);
- `go vet ./internal/traffic`;
- `gofmt` fuer die geaenderten Go-Dateien;
- statischer Linux/amd64-Build von `cmd/trafficchartd`.

Nicht abgeschlossen/nicht behauptet:

- `go test ./... -run '^$'` ueberschritt das aeussere Zeitlimit waehrend der
  paketuebergreifenden Kompilierung;
- `go vet ./...` wurde in dieser Revision nicht abgeschlossen;
- keine vollstaendige Projektsuite, Cross-Architektur- oder Hardwareabnahme.

Go184 korrigiert diesen konkreten Domain-Watcher-Konfigurationsfall und ist
keine Gesamtabnahme der funktionalen 1:1-Paritaet.
