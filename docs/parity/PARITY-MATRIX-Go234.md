# Go234 – deterministische Synchronisation der Shell-Differentialtests

| Problem im Test-Harness | Go234-Korrektur | Nachweis |
|---|---|---|
| `tc_mem_watch()` startet ein zusätzliches `sleep 30` im Aggregator-Prozessgruppenbaum; die bisherige Suche konnte dieses mit dem Poll-Sleep verwechseln | Dedizierter Marker im transparenten `sleep`-Wrapper, ausschließlich für `sleep 0.2`; der Memory-Watcher wird unverändert weitergereicht | `TestAggregatorSeedHoldAndGoneGraceMatchShippedTrafficchartAggUnderControlledClock` |
| Fake-Uptime und Conntrack-Eingabe konnten vor Abschluss des AWK-Polls weitergeschaltet werden | Marker wird nach `classes.json` konsumiert; erst danach werden Uhr und nächster Snapshot aktualisiert | `TestAggregatorSeedLateLabelsMatchShippedTrafficchartAggUnderControlledClock` |
| Vorzeitige Uhrfortschaltung erzeugte falsche adaptive Load-Werte und instabile Differentialläufe | Vollständige Seeds und Assertions bleiben erhalten; nur die Test-Synchronisation ist deterministisch | `TestAggregatorSeedTotalsWithNetifyLabelsMatchShippedTrafficchartAggUnderBusyBox` |

## Verifikation Go234

- `go test ./... -count=1`: bestanden, Exitcode 0; internes Traffic-Paket
  185,626 Sekunden, keine fehlgeschlagenen Assertions.
- 9 Hold/Gone-Varianten, 7 Late-Label-Varianten und 4 Netify-`APP_MAX`-Seeds:
  bestanden.
- 6 gezielte History-/Persistenztests mit `-race`: bestanden.
- `go vet ./...` und `go build ./...`: bestanden.
- `make verify-layout`, Init-Shellsyntax und beide LuCI-JavaScript-
  Syntaxprüfungen: bestanden.
- OpenWrt-Install-Staging in ein separates `DESTDIR`: bestanden.

Ein vollständiger Race-Gesamtlauf sowie reale OpenWrt-/NSS-/PPE-Hardwaretests
sind nicht abgenommen. Ein grüner Go-Testlauf allein ist kein Nachweis
vollständiger funktionaler 1:1-Gesamtsystemparität.
