# Go171 – Qdisc-Aggregate im BusyBox-AWK-Double-Format

Go171 korrigiert die Zahlenarithmetik innerhalb von `trafficchart-common::tc_dev_stats()`.
Das AWK-Original akkumuliert Drop-, ECN-, Backlog-, Overlimit-, Flow- und
CAKE-Mark-Werte als IEEE-754-`double` und formatiert erst das fertige Aggregat
mit `sprintf("%.0f", ...)`. Go170 hatte einzelne Qdisc-Werte bereits vor der
Aggregation in `uint64` gerundet und danach exakt addiert. Diese Reihenfolge
weicht sowohl bei Werten oberhalb von 2^53 als auch bei sub-unit-Werten ab.

Go hält die urspruenglichen AWK-Zahlen nun getrennt von den bereits fuer
Einzelwerte gerundeten API-Countern. Die Aggregatpfade addieren die Rohwerte in
AWK-Reihenfolge und runden erst an der gleichen Ausgabegrenze:

- `mq` mit `fq_codel`-Queues: dropped, ECN, Backlog-Bytes/-Pakete,
  `drop_overlimit`, `new_flow_count`, Flow-Zaehlungen und Overlimits;
- `cake_mq` mit CAKE-Child-Queues: entsprechende Health- und Backlog-Summen;
- NSS-Backlog-Summen ueber `nsstbl` und `nssfq_codel`;
- CAKE-Tin-`marks`-Zeilen sowie `sp_flows`-/`bk_flows`-Summen.

Die einzelne Root-/Qdisc-Ausgabe und die aeusseren `trafficchart-tc`-
Shellsummen bleiben auf ihren bisherigen Formatierungsgrenzen. Das JSON-Schema
aendert sich nicht.

## Differentialtests

`TestTCDevStatsMatchesShippedAWK` fuehrt die unveraenderte
`trafficchart-common::tc_dev_stats()`-AWK-Funktion mit BusyBox-AWK aus und
vergleicht die Ausgabe mit Go. Neue Grenzfaelle decken ab:

- `2^53 + 1` ueber mehrere fq_codel-Queues: AWK rundet das aggregierte Ergebnis
  auf `9007199254740992`; Go darf nicht `9007199254740993` ausgeben;
- zwei fractional Teilwerte von je `0.5`: erst addieren (Ergebnis `1`), dann
  runden; nicht beide Teilwerte vorher auf null runden;
- CAKE-`marks` mit `2^53` und `1`: dieselbe Double-Aggregation wie AWK.

`TestTCCounterGenerationsAcrossIndependentQdiscAndSysfsTransitionsMatchBusyBoxAWK`
prueft zusaetzlich weiterhin unabhaengige RX-/TX-Countergenerationen ueber
mehrere Polls, einschliesslich fehlender Richtungen, Source-Wechseln und
Counter-Resets.

## Verifikation

Bestanden:

- `go test ./internal/traffic -run 'TestTCDevStatsMatchesShippedAWK|TestTCCounterGenerationsAcrossIndependentQdiscAndSysfsTransitionsMatchBusyBoxAWK' -count=1 -timeout=180s`;
- breiter TC-/Link-/History-/Wi-Fi-/Reset-/Adaptive-Testfilter;
- entsprechender fokussierter Race-Filter fuer Qdisc-Differential und RX-/TX-
  Countergenerationen;
- projektweiter Test-Compile `go test -run '^$' ./...`;
- `go test ./cmd/trafficchartd -count=1`;
- `go vet ./...`;
- `make verify-layout` und `sh -n ../openwrt/trafficchart`;
- statische Linux-Cross-Builds amd64, arm64 und armv7.

Nicht als abgeschlossen ausgewiesen: die uneingeschraenkte vollstaendige
`go test ./...`-Gesamtsuite sowie reale OpenWrt-/NSS-/PPE-/WLAN-Hardwaretests.
Go171 belegt die genannten Qdisc-Aggregat- und Countergeneration-Semantiken,
nicht die vollstaendige funktionale 1:1-Paritaet des Gesamtsystems.
