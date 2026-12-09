# Paritaetsmatrix Go216 – TC-Ratenfeld-Semantik

| Shell-Verhalten | Go216 | Differential-/Regressionstest |
|---|---|---|
| `tc_dev_rate_kbit()` erkennt nur exakte Felder `bandwidth`/`rate` | `firstTCConfiguredRateToken()` vergleicht AWK-Felder case-sensitiv | `TestFirstTCConfiguredRateTokenMatchesBusyBoxAWK` |
| Nur ein Folgefeld mit ASCII-Ziffer am Anfang ist ein Ratewert | Go prueft das erste Byte auf `0` bis `9` | derselbe BusyBox-Differentialtest |
| Erste passende Rate in Datensatz-/Feldreihenfolge gewinnt | Go gibt den ersten gueltigen AWK-Feldwert zurueck | derselbe BusyBox-Differentialtest |
| `tc_dev_stats()` setzt `bw` nur mit dem ersten nichtleeren `bandwidth` ueber den gesamten Dump | Parser behaelt den ersten Wert je Qdisc; `shapeDetails()` waehlt den ersten nichtleeren Qdisc-Wert | `TestTCDevStatsMatchesShippedAWK` |
| `rtok[q]` wird nur fuer `nsstbl` aus exakt `rate` gesetzt | Go setzt `Rate` nur fuer `nsstbl` und exact-match Feld | `TestTCDevStatsMatchesShippedAWK` |
| Header-Schleife laeuft bis `i <= NF`; Schluessel im letzten Feld lesen `$(NF+1)` als leer | Go verarbeitet auch das letzte Feld und ueberschreibt mit leerem Wert | `TestTCDevStatsMatchesShippedAWK` |
| Groß-/Kleinschreibung, Tabs, NBSP/CR und Teilstrings folgen AWK-Feldgrenzen | gleiche Feldwahl ueber `awkFields()` | `TestFirstTCConfiguredRateTokenMatchesBusyBoxAWK` |

## Build-/Paketnachweise

Bestanden: fokussierte TC-Raten-, Qdisc-, `Sample()`- und WAN-Resolver-
Differentialtests normal, fokussierte Rate-/Qdisc-Tests mit Race Detector,
Testkompilierung aller Pakete, `go vet ./...`, `go build ./...`, statische
CGO-freie amd64/arm64/armv7/MIPSLE-softfloat-Cross-Builds, OpenWrt-Layout,
Init-Shellsyntax und frisches Install-Staging.

Die vollstaendige Laufzeittestsuite wurde durch das aeussere Zeitlimit vor
Abschluss von `internal/traffic` beendet und ist nicht bestanden/nicht
abgeschlossen. Reale OpenWrt-/NSS-/PPE-Hardwareabnahme bleibt offen. Details:
`CHANGES-Go216.md`.
