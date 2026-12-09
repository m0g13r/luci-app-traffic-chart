# Go176 – AWK-Double-Serialisierung und grosse Qdisc-Aggregate

Go176 richtet zwei weitere Grenzen zwischen `trafficchart-common::tc_dev_stats()`,
`trafficchart-tc` und dem Go-Sample an der Originalarithmetik aus.

## `Sent`/`pkts`: AWK-Double vor `sprintf("%.0f")`

Die Shaper-JSON-Felder `sent` und `pkts` werden nun immer zuerst mit AWK-
Numerikkoerzierung in `double` umgewandelt und erst danach mit der Rundung von
`sprintf("%.0f")` formatiert. Auch ein gueltiges Dezimal-Integer wird nicht
mehr direkt als `uint64` durchgereicht. Damit wird zum Beispiel
`9007199254740993` im Shaper-JSON zu `9007199254740992` und
`9007199254740995` zu `9007199254740996`.

Die aeusseren TC-Rohcounter bleiben davon getrennt: `iface.rx_bytes` und
`iface.tx_bytes` behalten weiterhin die originalen ganzzahligen Dezimalwerte,
sofern sie die dortigen ASCII-Dezimalregeln erfuellen. Ein neuer
`trafficchart-tc`-End-to-End-Test vergleicht beides in derselben Probe.

## Grosse generische Qdisc-Summen bis zur JSON-Grenze erhalten

Generische Root-, `mq`- und `cake_mq`-Pfade verwenden fuer Drop-, ECN-,
Backlog-, Overlimit-, fq_codel-XStat- sowie CAKE-Tin-Summen jetzt die
AWK-Double-Zwischenwerte bis zur JSON-Formatierung. Die Summe wird also nicht
vorzeitig auf `uint64` reduziert. Werte oberhalb `uint64` bleiben als
Dezimal-`json.Number` in `classes.json` erhalten, statt als `null` zu enden.

Davon getrennt bleibt die nachgelagerte BusyBox-`ash`-Stufe: Die fuer die
Poll-/Health-Counter verwendeten Werte werden aus dem AWK-formatierten
Dezimalwert in signed-64-Bit-Arithmetik ueberfuehrt. Ein ueberlaufender
negativer Endwert ist fuer die unsigned Go-Counteroberflaeche nicht verfuegbar,
waehrend der Shaper-JSON-Wert weiterhin die AWK-Zahl enthaelt. Das betrifft
insbesondere generische `mq`-Summen sowie CAKE-MQ-Kind- und Tin-Aggregate.

## Differentialtests

Der BusyBox-AWK-Test fuer `tc_dev_stats()` enthaelt neue Faelle fuer
`Sent`-/`pkts`-Rundung oberhalb `2^53`, generische `mq`-Summen und Root-/CAKE-MQ-
Werte oberhalb `uint64`. Der vollstaendige `trafficchart-tc`-Shell/Go-Test
enthaelt zusaetzlich:

- `Sent JSON AWK double rounding is separate from raw TC counters`;
- `generic mq oversized qdisc sums remain in classes JSON while ash wraps`.

Die Differentialtests vergleichen den vollstaendigen Shaper-JSON-Fragment-
Inhalt und die erste Shell-Ausgabezeile gegen BusyBox `ash` und BusyBox `awk`.

## Verifikation

- `TestTCDevStatsMatchesShippedAWK`: bestanden, einschliesslich der neuen
  `Sent`-/`pkts`- und grossen Qdisc-Summenfaelle.
- `TestTCSampleMatchesShippedTrafficchartTC`: bestanden, einschliesslich
  Rohcounter-vs.-Shaper-Rundung und `mq`-Summen mit `ash`-Wraparound.
- Breiter Filter `Test(TC|NSS|ResolveNSS|History|WiFi|Link|Reset|RateSync)`:
  bestanden.
- Derselbe Filter mit `-race`: bestanden.
- `go test ./cmd/trafficchartd`: bestanden.
- `go vet ./...`: bestanden.
- `make verify-layout`: bestanden.
- Shell-Syntax fuer OpenWrt-Init-Skript sowie beide Originalskripte: bestanden.
- Statische Linux-Builds fuer amd64, arm64 und armv7: bestanden.
- Uneingeschraenkte Gesamttestsuite und reale OpenWrt-/NSS-/PPE-Hardwaretests:
  weiterhin offen; sie werden nicht als bestanden ausgewiesen.

Go176 schliesst die beschriebenen AWK-Zahlen- und Qdisc-JSON-Grenzfaelle,
belegt aber keine vollstaendige funktionale 1:1-Paritaet des Gesamtsystems.
