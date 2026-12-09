# Go241 – UCI-SQM-Diagnose wie das Shell-Original

## Gefundene Abweichungen

Das unveränderte `nss-trafficchart.qos` prüft mehrere aktivierte SQM-Instanzen
mit:

```sh
uci -q show sqm 2>/dev/null | grep -c "\.enabled='1'"
```

Daraus folgen drei beobachtbare Regeln:

1. Jeder Fehler von `uci -q show sqm` ist durch `2>/dev/null` unterdrückt und
   führt über die leere Pipe zu einer Trefferzahl von null. Die Diagnose ist
   nicht fatal und darf keine zusätzliche stderr-Meldung erzeugen.
2. `uci show` gibt jeden Wert eines UCI-Listenfeldes als eigene
   `.enabled='value'`-Zeile aus. `grep -c` zählt daher jeden Listenwert, der
   exakt `'1'` ergibt, und nicht nur einmal pro Section.
3. Der Treffer ist textuell exakt. Ein Wert `' 1 '` enthält die gesuchte
   Zeichenfolge `.enabled='1'` nicht und darf nicht als aktiviert zählen.

Go hatte bisher UCI-Lesefehler zusätzlich protokolliert und nur einen Wert je
Section gezählt. Außerdem entfernte `strings.TrimSpace()` Whitespace, den das
Shell-`grep` nicht entfernt.

## Korrektur

`RunNSSQoSCheckInstances()` gibt bei einem fehlgeschlagenen UCI-Lese-/Parse-
Schritt jetzt still `nil` zurück. `countEnabledSQMInstances()` zählt sämtliche
Werte aus `section.Options["enabled"]`, vergleicht jeden davon aber exakt mit
`"1"`.

## Differential- und Regressionstests

- `TestNSSQoSCheckInstancesSuppressesUCIQueryErrorsLikeShippedShell` vergleicht
  den stillen Fehlerpfad mit BusyBox-ash.
- `TestCountEnabledSQMInstancesMatchesBusyBoxGrepForLists` führt das originale
  `uci | grep -c`-Muster unter BusyBox aus. Der Fall enthält normale Optionen,
  mehrere Werte derselben Liste sowie einen Whitespace-Wert.
- `TestCountEnabledSQMInstances` sichert zusätzlich Sections ohne Namen,
  deaktivierte Werte und Listenwerte ab.

## Übernommene Go240-Änderungen

Go241 enthält außerdem die NSS-Qdisc-Teilinstallationsparität: Scheitert das
`nssfq_codel`-Child-Add, bleibt die bereits installierte `nsstbl`-Root-Qdisc
wie im Shell-Original bestehen. Der DNS-Map-Restore verwendet inkrementelle
Order-Einträge statt eines quadratischen Gesamtscans; die AWK-Eviction- und
Flush-Reihenfolge bleibt erhalten.

Die großen unveränderten E2E-Testdateien werden auf derselben Partition nur
hart verknüpft, wenn die Quelle eine reguläre Datei mit passendem Modus ist.
Symlink-Quellen und nicht unterstützte Fälle behalten den Copy-Fallback.
Diese Optimierung verändert keine Test-Fixture-Inhalte und verkürzt nur
redundante Kopierarbeit.

## Verifikation Go241

Der finale Quellstand besteht `go test -json ./... -count=1 -timeout=300s`
mit Exitcode 0. Das Traffic-Paket benötigte 178,163 s; das JSON-Protokoll
enthält 2.615 PASS-Ereignisse, 5 explizite Skips und 0 FAIL-Ereignisse. Die
Skips betreffen Capture-Shutdown, IPv6-Raw-Socket und drei native NSS-/NFT-
Kernel-/Packet-Path-Tests, die eine passende Laufzeitumgebung bzw. Capabilities
benötigen.

Die geänderten NSS-/UCI-/DNS-Regressionen bestehen zusätzlich mit `-race`
(1,451 s). `gofmt`, `go vet ./...`, `go build ./...` und die Testkompilierung
aller Pakete bestehen. Statische Cross-Builds für Linux amd64, arm64, armv7
und MIPSLE-softfloat bestehen. `make verify-layout`, Shellsyntax (`sh -n`),
beide LuCI-JavaScript-Syntaxchecks und vollständiges OpenWrt-Install-Staging
unter `DESTDIR` bestehen.

Der vollständige Race-Lauf aller Tests und reale OpenWrt-/Qualcomm-NSS/PPE-
Hardwaretests wurden nicht ausgeführt. Vollständige funktionale 1:1-Parität
ist deshalb weiterhin nicht als Gesamtzustand abgenommen.
