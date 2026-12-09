# Paritätsmatrix Go219 – Wi-Fi-Preflight und Fehlerdiagnose

| Originalverhalten | Go219-Umsetzung | Nachweis / offener Punkt |
|---|---|---|
| `command -v iw` vor Hardwareprobe | Shell-PATH-Suche; erstes regulaeres Dateiobjekt gewinnt, auch ohne Execute-Bit | `TestWiFiIWAvailabilityMatchesBusyBoxCommandV`; `TestReadWiFiCountersFindsButCannotExecuteNonExecutableIWLikeBusyBox` |
| kein `iw` installiert | erfolgreicher leerer Sample, keine nl80211-Abfrage | `TestReadWiFiCountersTreatsMissingIWAsValidEmptySample` |
| `[ -n "$(ls /sys/class/ieee80211)" ]` | versteckte Eintraege allein zaehlen nicht als Hardware | `TestIEEE80211DirectoryVisibilityMatchesBusyBoxLSPreflight` |
| `iw dev` fehlgeschlagen | nicht-null Exitstatus bleibt Sample-Fehler; Teilstdout wird nicht akzeptiert | `TestReadIWDevInterfacesPropagatesCommandFailureAndParsesOutput` |
| AWK-Auswahl `AP`, `AP/VLAN`, `mesh point` | gleiche Feldbedingungen und Reihenfolge der Interface-Auswahl | `TestParseIWDevInterfacesMatchesShippedBusyBoxAWK` |
| Stationserfassung pro ausgewähltem AP/mesh | Kandidatennamen begrenzen den nativen nl80211-GET_STATION-Pfad | bestehende nl80211-/Wi-Fi-Station-Tests; Live-Treibervergleich noch offen |
| fehlgeschlagener Wi-Fi-Sample | feste Originalmeldung, `guard: `, `logger -t trafficchart`, maximal einmal pro 60s | `TestWiFiUnavailableWarningMatchesShellRateLimitAndGlobalGuardBudget`; `TestAggregatorGuardLoggerMatchesShellLoggerTagAndStreams` |
| `glog_msg()`-Budget | Wi-Fi- und Table-full-Meldungen teilen aktuell den Go-Zaehler von 50 | derselbe Budgettest; andere originale `glog_msg()`-Call-Sites sind noch nicht angeschlossen |

## Verifikationsumfang

Bestanden: fokussierte Tests, BusyBox-Differentialfixtures, drei Aggregator-Seed-
Referenzlaeufe, Wi-Fi-Generation-Lifecycle, fokussierter Race-Lauf,
Testpaket-Kompilierung, Vet, nativer Build, statische amd64/arm64/armv7/
MIPSLE-softfloat-Builds, OpenWrt-Layout, Init-Shellsyntax und frisches
Install-Staging.

Nicht abgeschlossen: volle `go test ./...`-Laufzeitsuite (aeusseres
Zeitlimit), Live-WLAN-/ath11k-/NSS-/PPE-Hardwarevergleich und die noch nicht
verbundenen Shell-`glog_msg()`-Diagnosepfade. Diese Matrix ist kein
Gesamtparitaetsnachweis.
