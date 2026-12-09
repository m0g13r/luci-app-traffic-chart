# Paritätsmatrix Go231 – Poll-Mittelpunkt, Wallclock-Refresh und Persistenzstatus

| Originalverhalten | Go231-Portierung | Nachweis |
|---|---|---|
| `hist_tick(tn)` und `persist_tick(tn)` verwenden `tn=(t0+uptime())/2` | Go verwendet denselben 5-ms-genauen Poll-Mittelpunkt für Cadence, Bucket-Dauer und Persistenz-`saved` | `TickHistoryAtPollMidpoint` / `FlushPersistenceAtPollMidpoint` im Daemonpfad |
| `wall_refresh()` sampelt `date +%s` und ein frisches `uptime()`; Refresh-Cadence basiert auf `tn` | Live-Refresh-Sample und Poll-Mittelpunkt sind getrennt | `TestHistoryWallRefreshUsesLiveOffsetSampleAndExactPollMidpoint` |
| `hist_close()` stempelt neue Zeilen mit `wall_ep(uptime())`, nicht mit `tn` | Go verwendet einen separaten späteren Uptime-Sample für Row-Zeitstempel | `TestHistoryCloseTimestampUsesFreshUptimeAfterPollMidpoint` |
| `p_saved = wall_ok ? wall_ep(tn) : 0` | `saved` folgt dem Wallclock-Guard und exakt demselben `tn` | `TestPersistenceSavedTimestampHonorsWallClockGateLikeShippedAWK` gegen BusyBox-AWK |
| Wallclock-Refresh alle 60s, bei blockiertem Zustand alle 15s | Refresh-Cadence wird am exakten Poll-Mittelpunkt verfolgt | `TestHistoryWallRefreshCadenceAndLastTimestampGateMatchAWK` |

Nicht abgenommen: vollständige Projekttestsuite, Race-Gesamtlauf,
OpenWrt-/NSS-/PPE-Hardware und vollständige Gesamtsystemparität.
