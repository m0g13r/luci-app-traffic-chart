# Go175 – NSS-XStat-Praesenz getrennt von uint64-Repräsentation

Go175 gleicht die NSS-Fallback- und Serialisierungsregeln in
`trafficchart-common::tc_dev_stats()` weiter an.

## XStat-Praesenz und feldweiser nsstbl-Fallback

Die BusyBox-AWK-Referenz fuehrt fuer NSS-XStats getrennte Praesenzmarker
(`hasdol`, `hasnfc`, `hasnewflows`, `hasmp`, `hasecn`, `hasdr`) und numerische
Werte. Ob ein Feld geliefert wurde, haengt nicht davon ab, ob der Wert in
Go-`uint64` passt. Ein vorhandenes `nssfq_codel`-Feld muss deshalb auch dann
den `nsstbl`-Fallback sperren, wenn die AWK-Double-Zahl groesser als
`uint64` ist oder negativ formatiert wird.

Go bewahrt jetzt die rohen AWK-Double-Werte fuer NSS-`ecn_mark`,
`drop_overlimit`, `new_flow_count`, `new_flows_len`, `old_flows_len` und
`maxpacket` bis zur JSON-Formatierung auf. `maxpacket` hat dazu jetzt eine
eigene `MaxPacketNumber`-Darstellung. Die Feldwahl fuer jedes XStat erfolgt
ueber die Praesenz des zugehoerigen Rohwerts, nicht ueber den Erfolg einer
`uint64`-Konvertierung. Normale, darstellbare Zaehler bleiben in der JSON-
Map weiterhin `uint64`; ausserhalb des Bereichs liegende AWK-Zahlen werden als
`json.Number` mit der `sprintf("%.0f")`-Dezimaldarstellung ausgegeben.

Der neue BusyBox-Differentialfall liefert `18446744073709551615` fuer die
XStats des ausgewaehlten `nssfq_codel`. BusyBox-AWK rundet diesen Wert intern
auf `18446744073709551616` (2^64). Go175 behaelt ihn fuer JSON und faellt
nicht mehr faelschlich auf die kleineren `nsstbl`-Werte zurueck. Weitere
Fixtures pruefen, dass ein expliziter Nullwert Vorrang hat, fehlende Felder
unabhaengig auf `nsstbl` zurueckfallen und bei mehreren Filtern der letzte
`nssfq_codel`-Eintrag wie im AWK-Original ausgewaehlt wird.

## Naechste BusyBox-ash-Akkumulatorstufe

Die Health-Zahlen, die `trafficchart-tc` nach `tc_dev_stats()` in seinen
signed-64-Bit-Summen addiert, verwenden jetzt eine eigene Wrap-Konvertierung.
Ein von AWK ausgegebenes 2^64 wird in BusyBox-`ash` zu 0. Ein positiver Wert,
der als signed-64 negativ wird, bleibt als Two's-Complement-Bitmuster bis zur
Geraetesummenbildung erhalten; so koennen mehrere Device-Werte wie im Shell-
Original gemeinsam wieder in den positiven Bereich laufen. Erst ein negatives
Endergebnis ist fuer die unsigned Go-Counteroberflaeche nicht verfuegbar. Die
JSON-Zahl bleibt davon getrennt und behaelt den zuvor formatierten AWK-Wert.

## Verifikation

- Vollstaendiger `TestTCDevStatsMatchesShippedAWK`: bestanden.
- Vollstaendiger `TestTCSampleMatchesShippedTrafficchartTC` einschliesslich des neuen NSS-Ueberlauf-Samples: bestanden.
- NSS-Tests einschliesslich Ueberlauf, explizitem Nullwert, feldweisem Fallback
  und Auswahl des letzten `nssfq_codel`: bestanden.
- `go test ./internal/traffic -run 'Test(TC|NSS|ResolveNSS)'`: bestanden.
- Derselbe TC-/NSS-Filter mit `-race`: bestanden.
- `TestTCNSSAWKNumericPresenceSurvivesUint64Overflow`: bestanden.
- Projektweiter Test-Compile (`go test ./... -run '^$'`): bestanden.
- `go test ./cmd/trafficchartd`: bestanden.
- `go vet ./...`: bestanden.
- OpenWrt-Layout und Init-Script-Shellsyntax: bestanden.
- Statische Linux-Builds amd64, arm64 und armv7: bestanden.
- Uneingeschraenkte Gesamt-Projekttestsuite und reale OpenWrt-/Qualcomm-NSS-
  Hardwareparitaet: weiterhin offen.

Go175 schliesst die beschriebenen NSS-XStat-Praesenz- und Zahlenformatierungs-
Faelle, nicht die vollstaendige funktionale 1:1-Paritaet des Gesamtsystems.
