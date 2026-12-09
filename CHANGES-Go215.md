# Go215 – `/proc/uptime`: Centisecond-Parser folgt BusyBox-AWK-Feldgrenzen

Go215 setzt auf Go214 auf und korrigiert eine konkrete Parserabweichung im
produktiven Daemon-Start- und Poll-Schedulerpfad.

## Erstes Feld von `/proc/uptime`

Das unveraenderte `trafficchart-agg` liest `/proc/uptime` in `uptime()` mit
`split(l, a, " ")` und verwendet `a[1]`. Die bisherige Go-Funktion
`parseProcUptimeCentiseconds()` verwendete dagegen `strings.Fields()`. Go
behandelt dabei zusaetzlich Unicode-Whitespace wie NBSP (U+00A0) und NEL
(U+0085) als Feldtrenner; BusyBox-AWK behaelt diese Bytes im Feld.

Bei einem solchen unerwarteten Inhalt konnte Go daher einen spaeteren
Zahlenwert als System-Uptime interpretieren, obwohl das Original noch das
erste Feld auswertet. Der Centisecond-Parser verwendet jetzt `awkFirstField()`
und damit dieselbe Feldgrenze wie die bereits portierte AWK-Semantik. Ein
nicht exakt dezimaler erster Token wird weiterhin als ungueltiger Messwert
abgelehnt, statt aus einem spaeteren Feld eine scheinbar gueltige Uptime zu
konstruieren.

## Regressionstest

`TestParseProcUptimeCentisecondsUsesBusyBoxAWKFirstField` fuehrt die
Originalaufteilung `split($0, f, " ")` unter BusyBox-AWK aus und vergleicht das
erste Feld direkt mit Go. Abgedeckt sind normale Werte, fuehrende ASCII-
Whitespace, Tabs sowie NBSP-/NEL-Faelle innerhalb und vor dem ersten Token.
Die Negativfaelle schlagen mit der vorherigen `strings.Fields()`-
Implementierung fehl.

## Verifikation Go215

Bestanden:

- Uptime-/Poll-Scheduler-Regressionen;
- dieselben fokussierten Tests mit `-race`;
- Testkompilierung aller Pakete (`go test -p 1 ./... -run '^$'`);
- `go vet ./...` und `go build ./...`;
- statische CGO-freie Linux-Cross-Builds fuer amd64, arm64, armv7 und
  MIPSLE-softfloat;
- `make verify-layout`, `sh -n ../openwrt/trafficchart` und frisches
  `make install DESTDIR=...`-Staging einschliesslich rpcd- und Domain-Updater-
  Symlinks.

Nicht abgeschlossen: Die vollstaendige `go test ./...`-Laufzeitsuite sowie
reale OpenWrt-/NSS-/PPE-Hardware- und Live-Netzwerk-Mount-Tests. Der erste
kombinierte Cross-Build-Lauf ueberschritt das aeussere Zeitlimit nach amd64;
alle vier Architekturen wurden anschliessend einzeln erfolgreich gebaut.
Go215 ist ein weiterer Paritaetsschritt, keine vollstaendige 1:1-Systemabnahme.
