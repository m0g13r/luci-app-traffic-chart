# Paritätsmatrix Go233 – `hist_load()` / `wall_refresh()`

| Originalverhalten | Go233-Portierung | Nachweis |
|---|---|---|
| `wall_refresh(ht0[1])` behält `wall_at=ht0[1]`, liest `date` und danach einen eigenen `uptime()`-Wert für `wall_off`; `persist_attach1()` erhält weiter `ht0[1]` | Go trennt Startup-, Wallzeit- und Refresh-Uptime-Sample; Attach verwendet den ursprünglichen Startup-Sample | `TestHistoryWallStartupKeepsSeparateHt0DateAndWallRefreshSamples` |
| `hist_load(T)` ermittelt `wall_ok ? wall_ep(uptime()) : 0` je Tier | Go liest in Produktions-Startup einen frischen `/proc/uptime`-Sample vor jedem Tier und rundet mit dem gecachten Offset | `TestHistoryLoadUsesFreshUptimePerTierAndSalvagesValidLinesLikeAWK` |
| Bei `wall_ok=0` wird keine Future-Klassifizierung vorgenommen | Kein Uptime-Sample; alle gültigen Zeilen bleiben in der History | derselbe BusyBox-AWK-Differentialtest, blockierter Wallclock-Fall |
| `hist_load()` ignoriert ungültige Zeilen einzeln und lädt folgende gültige Zeilen weiter | Runtime-Mirror wird zeilenweise gelesen und jede kompakte Zeile einzeln validiert | beschädigte Zeile zwischen zwei gültigen AWK-/Go-Fixtures |
| Bei unplausiblem `date` setzt `wall_refresh()` `wall_ok=0`, ohne `last_t` neu zu laden | Go bewahrt den bisherigen `historyLastT`-High-Water-Mark | `TestHistoryWallRefreshBelowPlausibleEpochPreservesLastTLikeAWK` |
| `hist_prune_future()` filtert die gültigen RAM-Zeilen und ruft bei Änderungen `hist_write()` auf | Go filtert zeilenweise und schreibt nur bei entfernten Future-Zeilen die verbleibenden gültigen Zeilen neu | `TestHistoryFuturePruneSalvagesAndRewritesRowsLikeAWK`, Bytevergleich |

Verifiziert: 16 fokussierte Tests und dieselben 16 Tests mit `-race`, Paket-
Kompilierung, `go vet`, `go build`, amd64-/arm64-/armv7-/MIPSLE-softfloat-
Cross-Builds, OpenWrt-Layout, Shell-/JavaScript-Syntax und OpenWrt-Install-
Staging.

Nicht abgenommen: vollständige Laufzeittestsuite, kompletter Race-Lauf,
Live-NSS-/PPE-/Router-Hardware und vollständige Gesamtsystemparität.
