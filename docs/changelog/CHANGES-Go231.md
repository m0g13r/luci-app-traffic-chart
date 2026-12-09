# Go231 – History- und Persistenz-Zeitbasen wie `trafficchart-agg`

## Abweichungen

Der Shell-Hauptloop berechnet nach `parse_pass()` den Poll-Mittelpunkt
`tn = (t0 + uptime()) / 2`. Dieser Wert steuert `hist_tick(tn)` und
`persist_tick(tn)`. Die Shell verwendet daneben zwei weitere Zeitpunkte:

- `wall_refresh(tn)` sampelt für den gecachten Offset ein frisches `date +%s`
  und ein frisches `/proc/uptime`.
- `hist_close()` erzeugt den Bucket-Zeitstempel mit einem weiteren frischen
  `wall_ep(uptime())`, nicht mit `tn`.
- `persist_flush_one()` setzt `p_saved` nach einem erfolgreichen Flush auf
  `wall_ok ? wall_ep(tn) : 0`.

Go verwendete zuvor für History und Persistenz im Wesentlichen den späteren
Wartungszeitpunkt. Dadurch wurden die Poll-Cadence, der gecachte Offset und der
`p_saved`-Zeitstempel nicht in allen Randfällen mit den Shell-Zeitbasen
berechnet. Außerdem ignorierte Go den `wall_ok`-Guard beim `saved`-Status.

## Korrektur

- Der exakte Poll-Mittelpunkt wird aus den beiden `/proc/uptime`-Centisekunden-
  Samples berechnet und in halben Centisekunden weitergereicht. Ein ungerader
  Sample-Summenwert behält damit die 5-ms-Auflösung von `tn`.
- History-Takt, Bucket-Dauer, lokale Hour-/Day-Bucket-Schlüssel und
  Persistenz-`saved` verwenden denselben Poll-Mittelpunkt wie `hist_tick(tn)` /
  `persist_tick(tn)`.
- `wall_refresh()` erhält einen separaten Live-Wallclock-/Uptime-Sample für
  seinen gecachten Offset. Die 60-/15-Sekunden-Refresh-Cadence wird dagegen
  weiterhin anhand von `tn` verfolgt.
- Beim tatsächlichen Schließen eines History-Buckets verwendet Go einen
  weiteren aktuellen Uptime-Sample für `wall_ep(uptime())`, wie `hist_close()`.
- `saved` ist nur bei `historyWall.wallOK` ungleich null und verwendet sonst
  exakt `0`. Bei gültiger Uhr stammt es aus dem gecachten Offset plus `tn`,
  nicht aus der möglicherweise gesprungenen Systemuhr.

## Regressionen

`TestPersistenceSavedTimestampHonorsWallClockGateLikeShippedAWK` extrahiert die
unveränderte `persist_flush_one()`-Funktion aus `trafficchart-agg`, führt sie
unter BusyBox-AWK aus und vergleicht `p_saved` mit Go:

- `wall_ok=0` bei plausibler Epoch ergibt `saved=0`.
- `wall_ok=1` ergibt exakt `wall_ep(tn)`.
- Der Test verwendet absichtlich einen Poll-Mittelpunkt von 123,405 Sekunden,
  also einen Fall, der sich von beiden Centisekunden-Endpunkten unterscheidet.

`TestHistoryWallRefreshUsesLiveOffsetSampleAndExactPollMidpoint` prüft die
getrennte Offset- und Poll-Zeitbasis. `TestHistoryCloseTimestampUsesFreshUptimeAfterPollMidpoint`
prüft, dass neu geschlossene History-Buckets den späteren `hist_close()`-Sample
und nicht den Poll-Mittelpunkt als Row-Zeitstempel verwenden. Die bestehenden
60-/15-Sekunden-Cadence-Tests bleiben aktiv.

Ein Negativkontrolllauf mit der alten Go-Bedingung reproduziert die zuvor
beobachtete Abweichung im blockierten Uhrzustand.

## Verifikation

- Persistenz-/History-Fokusgruppe: bestanden (normal und `-race`).
- BusyBox-AWK-Differentialtest für `persist_flush_one()`: bestanden.
- Alle Go-Testpakete kompilieren mit `go test ./... -run '^$'`.
- `go vet ./...` und `go build ./...`: bestanden.
- OpenWrt-Layout-, Init-Shell- und beide LuCI-JavaScript-Syntaxchecks: bestanden.
- Cross-Builds: amd64, arm64, armv7 und MIPSLE-softfloat bestanden.
- OpenWrt-Install-Staging: bestanden.

Die vollständige Laufzeittestsuite, ein vollständiger Race-Gesamtlauf und reale
OpenWrt-/NSS-/PPE-Hardwaretests sind nicht als bestanden ausgewiesen.
Vollständige funktionale 1:1-Gesamtsystemparität bleibt unbewiesen.
