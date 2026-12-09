# Go199 – Spaet eintreffende apps.map-Labels im Seed-Differential

Go199 aendert **keinen Produktivcode**. Der Go-Aggregator stimmt bei Labels, die
waehrend des Holds eintreffen, sich aendern oder verschwinden, mit dem
ausgelieferten `trafficchart-agg` ueberein.

## Harness

- `shippedRunOptions{Clock, Prepare}` ersetzt den blanken `clock`-Parameter von
  `runShippedAggSequenceFull`. `Prepare(poll)` laeuft vor dem Konntrack-Swap
  jedes Polls (Poll 0: vor dem Start). Mit gesteuerter Uhr schlaeft das
  Original zu diesem Zeitpunkt (`waitForShippedSleep`), die Aenderung ist also
  nicht mit seinem Polling verwoben.
- `compareGoWithShippedHooks(..., beforePoll)` bildet dasselbe auf der Go-Seite
  ab; `compareGoWithShipped` delegiert unveraendert.
- Bestehende Tests sind unveraendert gruen (Clock-Test als Regression).

## Neuer Test

`TestAggregatorSeedLateLabelsMatchShippedTrafficchartAggUnderControlledClock`
(`aggregator_seed_latelabel_parity_test.go`). Pro Konntrack-Tupel ein
Label-Verlauf ueber 10 Polls: spaet eintreffendes spezifisches Label, von
Anfang an vorhanden, generisch (HTTP/S, SSL/TLS, QUIC) dann spezifisch,
DPI-Update (spezifisch -> anderes spezifisch), mit Host, nur generisch, nie
und wieder entfernt. `apps.map` wird wie bei `trafficchart-apps` zuerst ersetzt,
dann `apps.map.ver` hochgezaehlt (nur bei Aenderung). Die Flows stammen aus dem
Luecken-Generator von Go198 (Flows verschwinden/kehren zurueck).

Varianten: Default (Seeds 81-83 fest, plus `SEED_SWEEP`), `APP_HOLD` 5 und 1,
`startempty` (Map im ersten Poll leer: das Original bucht dann ohne Hold,
`namap == 0`; spaetere Labels treffen auf bereits freigegebene Flows).

Negativkontrolle: Sieht Go die Map jeweils einen Poll zu spaet, schlaegt der
Vergleich an (andere Apps/Fallback-Namen ab Poll 3).

## Verifikation

- Alle Varianten plus Sweep (Seeds 900-907): bestanden (15 Laeufe).
- `gofmt`, `go vet` (amd64, arm, mipsle, arm64), `make verify-layout`.
- Vollstaendige Paketsuite `internal/traffic` (BusyBox ohne Applet-Praeferenz):
  950 Tests bestanden, Exit 0 (vier Hardware-/Raw-Socket-Skips wie zuvor).

## Grenzen / Offen

- Die Map aendert sich nur zwischen Polls; Aenderungen waehrend eines laufenden
  Polls und ein Versionsmarker ohne Inhaltsaenderung bzw. fehlende `.ver` (Original:
  Map wird jeden Poll gelesen) sind nicht erzeugt.
- Nur apps.map-Labels; DNS/SNI-Karten, die sich mitten im Lauf aendern, sind
  nicht kombiniert.
- Uhrspruenge und Intervalle ungleich 1 s sowie Hardwareparitaet
  (OpenWrt/NSS/PPE) bleiben offen. Keine vollstaendige 1:1-Paritaet belegt.
