# Go187 – History-Archivvalidierung an `hist_valid()` angeglichen

Go187 portiert den strikten Restore-Vertrag der History-Archive aus
`trafficchart-agg` in den produktiven Go-Reader (`validHistoryRowShape()` und
`validHistoryCountMap()`). Der bisherige Go-Validator verwendete an mehreren
Stellen die allgemeinere JSON-Semantik und konnte dadurch beschädigte oder
abweichend serialisierte Zeilen akzeptieren, die das ausgelieferte BusyBox-AWK
verwirft.

## Produktivcode

- Die Top-Level-Felder muessen in der AWK-Reihenfolge `t`, `dt`, `in`, `out`,
  `a`, `d`, `h`, `sh` stehen.
- Das `sh`-Objekt muss `rx` vor `tx` enthalten.
- JSON-Whitespace ausserhalb von Stringwerten wird abgelehnt; Leerzeichen
  innerhalb von Labels und Schluesseln bleiben zulaessig.
- Steuerbytes einschliesslich DEL (`0x7f`) und Backslashes werden abgelehnt,
  wie `hist_valid()` mit `[[:cntrl:]]` und Backslash-Pruefung.
- Leere Schluessel in den History-Maps werden abgelehnt.
- App- und Host-Tupel duerfen nur `[in,out]` oder `[in,out,relations]`
  enthalten; ein viertes Element ist ungueltig.
- Leere Related-Listen werden abgelehnt. Das Original-`rel_strip()` entfernt
  nur eine oder mehrere tatsaechliche Related-Zeilen; ein leeres `[]` bleibt
  stehen und faellt danach durch `hist_map_valid()`.
- Device-Tupel behalten die Originalvarianten `[in,out]`,
  `[in,out,label]`, `[in,out,relations]` und
  `[in,out,label,relations]`.

## Differential-Regression

`TestHistoryArchiveValidationMatchesShippedBusyBoxAWK` extrahiert die
unveraenderten Funktionen `hist_map_valid()`, `rel_strip()`, `hist_t()` und
`hist_valid()` aus `traffic-chart_original/trafficchart-agg` und fuehrt sie
unter BusyBox-AWK aus. Dreizehn Archivfixtures vergleichen die Annahmeentscheidung
mit dem Go-Validator: leere Maps, gueltige Relations/Labels sowie leere
Relations, Extra-Tupelfelder, leere Map-Keys, DEL, JSON-Whitespace und
abweichende Feldreihenfolge.

Der bestehende Tooltip-History-Test validiert jetzt die unveraenderte, tatsaechlich
persistierte JSON-Zeile statt eine Map erneut zu serialisieren. Damit prueft er
die Feldreihenfolge, die der Original-Reader wirklich voraussetzt.

## Verifikation

Bestanden:

- `go test ./internal/traffic -run 'History|Persistence|Persist' -count=1`
- derselbe History-/Persistence-Filter mit `-race`
- `go test ./internal/traffic -run TestHistoryArchiveValidationMatchesShippedBusyBoxAWK -count=1`
- `go test ./... -run '^$' -count=1` (alle Pakete kompilieren)
- `go vet ./...`
- statische Cross-Builds Linux amd64, arm64, armv7 und MIPSLE softfloat
- `make verify-layout`
- `sh -n openwrt/trafficchart`

Nicht abgeschlossen:

- `go test ./... -count=1 -timeout=170s` ueberschritt das aeussere
  Ausfuehrungszeitlimit, nachdem `cmd/trafficchartd` bestanden hatte; der
  vollstaendige Testlauf ist nicht abgenommen.
- reale OpenWrt-/NSS-/PPE-Hardwarevalidierung bleibt offen.

Go187 schliesst die beschriebenen History-Archiv-Restore-Abweichungen. Es ist
keine vollstaendige funktionale 1:1-Abnahme des Gesamtsystems.
