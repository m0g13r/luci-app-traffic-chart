# Go198 – APP_HOLD/GONE_GRACE unter gesteuerter Uhr im Seed-Differential

Go198 aendert **keinen Produktivcode**: Der Go-Aggregator stimmt bei den
wanduhrabhaengigen Pfaden APP_HOLD und GONE_GRACE mit dem ausgelieferten
`trafficchart-agg` ueberein. Neu ist die Harness-Faehigkeit, das Original mit
exakt gesteuerter Zeit laufen zu lassen.

## Harness: gesteuerte Uhr

- `runShippedAggSequenceFull(..., clock func(poll int) string, ...)`
  (`aggregator_seed_parity_test.go`): Das Original laeuft aus einer Kopie, in
  der die festen `/proc/uptime`-Zugriffe auf eine Testdatei zeigen. Vor jedem
  Poll steht dort `clock(poll)`; Go bekommt dieselben Zeitpunkte ueber den
  `Poll`-Parameter. Bestehende Aufrufer sind unveraendert
  (`runShippedAggSequence`/`...WithPersistHelper` delegieren mit `nil`).
- Rennen und Behebung: Das Original misst seine Arbeitszeit als
  `uptime() - t0` **nach** `emit()`, `hist_tick()` und `persist_tick()`.
  Stellte die Harness die Uhr schon beim Erscheinen von `classes.json` weiter,
  sah das Original gelegentlich eine volle Sekunde Arbeit und erhoehte sein
  adaptives Intervall (`load.interval` 2 statt 1; erster Lauf: 1 von 14
  Laeufen, spaeter etwa jeder dritte bei Seed 705). Die Harness wartet jetzt
  (`waitForShippedSleep`, Linux `/proc`), bis das Original im `sleep` steht, und
  stellt erst dann Uhr und Konntrack weiter. Danach 5/5 Wiederholungen von
  Seed 705 und der volle Lauf ohne Fehler.

## Neuer Test

`TestAggregatorSeedHoldAndGoneGraceMatchShippedTrafficchartAggUnderControlledClock`
(`aggregator_seed_clock_parity_test.go`): 10 Polls im 1-s-Raster. Etwa jeder
zweite Flow ist unetikettiert (Hold bis `APP_HOLD_SEC`), etwa jeder dritte
fehlt 1-6 Polls (Zustand bleibt bis `GONE_GRACE`, danach Neuaufnahme).
Varianten: Default, `APP_HOLD` 1 und 5, `GONE_GRACE` 1 und 2, gebrochen
(2.5/2.5), negativer Hold (-2). Seeds: fest 71-73 (Default) bzw. 71, plus
`SEED_SWEEP=a-b`.

Negativkontrollen: Weicht der Go-Wert fuer `APP_HOLD` (1 statt 3) oder
`GONE_GRACE` (1 statt 5) vom Original ab, schlaegt der Vergleich sofort an
(fehlende/zusaetzliche Apps, Hosts und Geraete); die Eingaben wirken also.

## Verifikation

- Alle Varianten plus Sweep (Seeds 700-705 und 800-807): bestanden.
- `gofmt`, `go vet` (amd64, arm, mipsle, arm64), `make verify-layout`.
- Vollstaendige Paketsuite `internal/traffic` (BusyBox ohne Applet-Praeferenz):
  949 Tests bestanden, Exit 0 (vier Hardware-/Raw-Socket-Skips wie zuvor).

## Grenzen / Offen

- Die Uhr schreitet gleichmaessig um 1 s; Spruenge, Rueckwaertsuhr und
  Intervalle ungleich 1 s sind in dieser Harness nicht erzeugt. Adaptives
  Intervall unter echter Last bleibt in der Go-Harness mit `Finish(0)`
  nachgebildet, nicht gemessen.
- Etiketten, die erst waehrend des Holds eintreffen (apps.map-Aenderung
  mitten im Lauf), sind nicht abgedeckt.
- Hardwarepaarität (OpenWrt/NSS/PPE) weiterhin offen. Keine vollstaendige
  1:1-Paritaet belegt.
