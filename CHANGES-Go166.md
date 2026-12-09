# Go166 – TC-/SQM-Counter wie BusyBox-AWK als Double verarbeiten

Go166 portiert die IEEE-754-Zahlenarithmetik aus `trafficchart-agg::tc_update()`
und `rate_json()` auch in die TC-/SQM-Counterpfade. Das Shell-Original koerzt
TC-Helperwerte nicht in exakte Ganzzahlen: `f[n] + 0` wandelt sie in AWK-
Doubles, und erst darauf werden Counter-Abnahme, Delta und kumulative Summe
berechnet. Go hatte hier bislang `uint64`-Subtraktion und -Akkumulation.

## 1. TC-Bytecounter, kumulierte Linkwerte und Raten

`busyBoxAWKCounterDelta()` konvertiert aktuellen und vorherigen Counter zuerst
in `float64`, prueft anschliessend den Rueckgang und berechnet das Delta. Bei
einem Counter-Reset wird wie im AWK der aktuelle Wert als Delta verwendet.
Diese Funktion wird fuer `Aggregator.UpdateTC()` und den Link-Accounting-Pfad
verwendet. `tcTotalRX/TX`, `tcRateSample` und der daraus berechnete gepaarte TC-
Rate-Ring speichern Double-Werte statt exakter `uint64`-Summen.

Auch die L2-/HM-Link-Kalibrierung und `un_cum_rx/tx` verwenden nun dieselbe
Beziehung aus globalen Double-Totals und gespeicherten Snapshots wie AWK:
`tc_update()`/`parse_pass()` schreiben `tcc_*`-/`ct_tot_*`-Totals fort,
`cal_update()` subtrahiert die `cs_*`-Baselines und `un_update()` die
`up_*`-Baselines. Go summiert daher nicht mehr lokale Poll-Deltas fuer diese
beiden Pfade. Die Totals laufen auch bei partiell fehlenden TC-Richtungen
unabhaengig weiter; fehlgeschlagene Conntrack-Polls markieren das laufende
Kalibrierfenster ungueltig und verschieben die Unaccounted-Baseline hinter den
nicht verifizierbaren Zeitraum. `hist_reset()` setzt die CT-Totals und beide
Snapshot-Lebenszyklen zurueck, behaelt aber die globalen TC-Totals.
`linkAccounting.output()` rundet die nichtnegativen Unaccounted-Bytewerte wie
AWK erst bei `%.0f` mit ties-to-even.

BusyBox-Differentialtests mit Werten um 2^53 pruefen die Bytecounter-Differenz,
das kumulative TC-Total samt Rate-Ring und die Wire-Paketcounter:

- `TestTCCounterDeltaUsesBusyBoxAWKDoublePrecision`
- `TestTCCumulativeRateUsesBusyBoxAWKDoubleCounterArithmetic`
- `TestTCPacketCounterDeltaUsesBusyBoxAWKDoublePrecision`
- `TestLinkUnaccountedAndCalibrationSubtractGlobalAWKDoubleBaselines`
- `TestTCShaperHistoryBucketsSubtractGlobalAWKDoubleBaselines`

## 2. Drop-, ECN- und Backlog-History

Auch `tc_update()` liest Drop-/ECN-/Backlog-Felder mit `+ 0` als AWK-Double.
Go speicherte die historischen Shaper-Werte bisher als `uint64` und summierte
Deltas exakt. `HistoryShaper` haelt die internen 5m-/1h-/1d-Werte nun als
`float64`; optionale Drop-/ECN-Deltas verwenden dieselbe AWK-Counterfunktion.
Backlog-Maxima werden ebenfalls erst nach der Konvertierung zu `float64`
verglichen. Wichtig ist auch die globale AWK-Buchhaltung: `shd_*`/`she_*`
werden daemonweit kumuliert, und ein Bucket speichert die Differenz zu seinem
letzten `ssh_*`-Snapshot. Go fuehrt deshalb globale `tcShaperTotals` und
separate 5m-/1h-/1d-Baselines; lokale Null-basierte Summen waeren bei einem
hohen globalen Double nach einem Qdisc-Reset nicht gleichwertig. Beim
JSON-Commit werden die drei Werte pro Richtung mit dem BusyBox-kompatiblen
`%.0f`-Half-even-Formatter als Ganzzahlen ausgegeben.
Das bestehende JSON-Schema mit `sh.rx` und `sh.tx` als Integer-Arrays bleibt
unveraendert; Unmarshal/Marshal-Roundtrip ist abgedeckt.

`TestTCShaperHistoryCountersUseBusyBoxAWKDoubleArithmetic` prueft RX/TX-Drop,
ECN und Backlog gegen BusyBox-AWK einschliesslich JSON-Serialisierung und
Roundtrip. `TestTCShaperHistoryBucketsSubtractGlobalAWKDoubleBaselines` prueft
zusaetzlich die globale `shd_*`-Addition, das `ssh_*`-Bucket-Delta und die
Baseline-Aktualisierung nach dem Schliessen eines Stunden-Buckets.

## Verifikation

Bestanden:

- `go test ./internal/traffic -run '(TC|History|WiFi|Wifi|Reset|Link|UnRate|Unaccounted|Calibration)' -count=1`;
- fokussierte BusyBox-Differentialtests fuer TC-Bytes, TC-Pakete, TC-Rate-Ring,
  Shaper-Drop/ECN/Backlog, Unaccounted-Linkbytes und Wi-Fi-Zahlenarithmetik;
- fokussierte Race-Tests fuer die TC-/Wi-Fi-/Reset-/Link-Baselinepfade;
- `go test ./cmd/trafficchartd -count=1`;
- `go vet ./...`;
- `make verify-layout`, `sh -n ../openwrt/trafficchart`;
- statische CGO-freie Linux-Cross-Builds, einzeln fuer amd64, arm64 und armv7.

Nicht abgeschlossen: `go test ./internal/traffic -count=1` ueberschritt das
aeussere 280-Sekunden-Ausfuehrungslimit. Die komplette Go-Test-/Race-Suite,
reale OpenWrt-/Qualcomm-NSS-Hardwaremessungen und die vollstaendige funktionale
1:1-Paritaet sind nicht nachgewiesen.
