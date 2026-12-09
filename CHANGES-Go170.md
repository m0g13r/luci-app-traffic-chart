# Go170 – TC-Root-Paketzahlen nur bei gueltigem Root-Bytecounter

Go170 korrigiert eine Abweichung zwischen `TCCollector.Sample()` und dem
Original `trafficchart-common::tc_dev_stats()` / `trafficchart-tc`.

Das AWK-Original gibt die aeussere Root-Paket-Spalte nur dann aus, wenn der
Root-`Sent`-Bytewert ein nichtleeres reines Dezimalfeld ist. Konkret gilt in
`tc_dev_stats()`:

- `bytes` beginnt als `-` und wird nur bei `sent[1] ~ /^[0-9]+$/` gesetzt.
- `pkts` beginnt ebenfalls als `-` und wird nur gesetzt, wenn `bytes != "-"`
  und `pk[1] ~ /^[0-9]+$/` gilt.
- `trafficchart-tc` faellt danach fuer `pk="-"` unabhaengig auf
  `sysfs/$dev/statistics/tx_packets` zurueck.

Go hatte `SentPackets` unabhaengig von `SentBytes` weitergereicht. Ein qdisc-
Datensatz wie `Sent invalid bytes 123 pkt` wurde dadurch als Paketzaehler 123
verwendet, obwohl das AWK-Original die qdisc-Paketzahl verwirft und den
sysfs-Wert nimmt. Im reproduzierbaren Fall lieferte AWK 4567, Go169 dagegen
123.

`parseTCQdiscs()` gibt den Root-Paketzahler jetzt nur weiter, wenn der Root-
Bytewert gueltig und dezimal ist. `tcDecimalCounterPtr()` prueft die reine
ASCII-Dezimalform wie die AWK-RegEx; die AWK-Zahlenkoerzierung fuer das
Shaper-JSON (`Sent`/`pkts`) bleibt davon getrennt und unveraendert. Dadurch
bleiben `Sent`-JSON-Felder mit AWK-Numeric-Coercion kompatibel, waehrend die
aeusseren Byte-/Packet-Spalten strikt dezimal bleiben.

Die Sample-Integration laeuft nun mit `/bin/sh`, BusyBox-`awk` und
PATH-gesteuerten `tc`-/`ip`-/`uci`-/`devlink`-Stubs. Das vermeidet, dass ein
Debian-BusyBox-Build mit eingebauten `tc`-/`ip`-Applets die Stubs umgeht und
der Test unbemerkt uebersprungen wird. Der Shell-Test fuehrt weiterhin die
mitgelieferten `trafficchart-tc`-/`trafficchart-common`-Quellen und BusyBox-
AWK aus.

Differential-/Regressionstests:

- `TestTCSampleMatchesShippedTrafficchartTC/invalid_qdisc_byte_token_forces_sysfs_packet_fallback`
- `TestTCDevStatsMatchesShippedAWK/invalid_decimal_root_bytes_suppress_outer_packets_despite_numeric_qdisc_packet_token`
- `TestParseTCQdiscsSuppressesPacketsWhenRootBytesInvalid`
- `TestHistoryResetPreservesIndependentCounterGenerationsLikeBusyBoxAWK`

Der letzte Test bestaetigt zusaetzlich den zuvor geprueften Reset-Fall: Das
AWK-Original behaelt bei `hist_reset()` die unabhaengigen Drop-/ECN- und
Byte-/Paket-Counter-Baselines; nur die angesammelten History-Totals werden
geleert. Go169 hatte dieses Verhalten bereits korrekt. Es wurde kein
unnoetiger Reset der Baselines in die Produktionslogik uebernommen.

## Verifikation

Bestanden:

- vollständiger `TestTCSampleMatchesShippedTrafficchartTC`-Durchlauf mit allen
  Shell-/Go-Samples einschliesslich des vorher abweichenden sysfs-Paket-Fallbacks;
- `TestTCDevStatsMatchesShippedAWK` mit BusyBox-AWK und dem neuen ungueltigen
  Root-Byte-/gueltigen Paket-Token-Fall;
- Parser-Regression fuer die Abhaengigkeit zwischen Root-Bytes und -Paketen;
- fokussierter `hist_reset()`-Baseline-Differentialtest.

Zusätzliche Verifikation, jeweils erfolgreich:

- `go test ./internal/traffic -run 'TC|LinkAccounting|AdaptiveRateSync|HistoryReset|WiFiStation' -count=1 -timeout=180s`;
- der fokussierte Vier-Test-Filter fuer Sample, `tc_dev_stats()`, Parser und Reset, auch mit `-race`;
- `go test ./cmd/trafficchartd -count=1` und projektweiter Test-Compile `go test -run '^$' ./...`;
- `go vet ./...`;
- `make verify-layout` und `sh -n ../openwrt/trafficchart`;
- statische CGO-freie Linux-Cross-Builds fuer amd64, arm64 und armv7.

Nicht abgeschlossen: die uneingeschraenkte vollstaendige `go test ./...`-Suite
sowie reale OpenWrt-/Qualcomm-NSS-/PPE-Hardwaretests. Go170 belegt diese
konkreten TC-Counter- und Reset-Semantiken, nicht die vollstaendige funktionale
1:1-Paritaet des Gesamtsystems.
