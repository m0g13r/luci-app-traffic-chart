# Paritaetsmatrix Go215 – `/proc/uptime`-Feldgrenze

| Shell-Verhalten | Go215 | Differential-/Regressionstest |
|---|---|---|
| `uptime()` verwendet `split(l, a, " ")` und liest `a[1]` | `parseProcUptimeCentiseconds()` verwendet `awkFirstField()` statt Unicode-Whitespace-basiertem `strings.Fields()` | `TestParseProcUptimeCentisecondsUsesBusyBoxAWKFirstField` |
| ASCII-Space-/Tab-Separatoren | BusyBox-AWK-kompatible erste Feldwahl | derselbe BusyBox-Differentialtest |
| NBSP/NEL sind kein AWK-Feldseparator | Zeichen bleiben Teil des ersten Tokens; der ungueltige Token wird abgelehnt | derselbe Test; Negativfaelle schlagen mit alter Implementierung fehl |
| Normale `/proc/uptime`-Dezimalwerte | Centisekunden-Umwandlung unveraendert | `TestParseProcUptimeCentiseconds`; `TestParseProcUptimeSecondsMatchesShippedBusyBoxAWK` |

## Build-/Paketnachweise

Bestanden: fokussierte Uptime-/Poll-Scheduler-Tests normal und mit Race
Detector, Testkompilierung aller Pakete, `go vet ./...`, `go build ./...`,
statische CGO-freie Linux-Cross-Builds amd64/arm64/armv7/MIPSLE-softfloat,
OpenWrt-Layout, Init-Shellsyntax und frisches Install-Staging.

Nicht als bestanden ausgewiesen: vollstaendige `go test ./...`-Laufzeitsuite,
reale OpenWrt-/NSS-/PPE-Hardwareabnahme und Live-Mounttests. Go215 schliesst
die hier aufgefuehrte Parserabweichung, nicht die Gesamtsystemparitaet.
