# Paritätsmatrix Go232 – Persistenz-Attach und gecachte Wallclock

| Originalverhalten | Go232-Portierung | Nachweis |
|---|---|---|
| `persist_attach1(i,t)` prüft zukünftige Archivzeilen nur bei `wall_ok` | Attach erhält `wallOK` explizit; bei `false` werden gültige Zeilen gemerged | `TestPersistenceAttachFutureRowsAreGatedByWallOKLikeShippedAWK` |
| Bei gültiger Wallclock gilt `ht > wall_ep(t)+5` | Go verwendet exakt den zum Start-/Poll-Uptime-Sample gehörenden `wallEpoch+5`-Grenzwert; `+5` bleibt inklusiv, `+6` wird future | BusyBox-AWK-Differentialtest mit beiden Grenzfällen |
| Bei blockierter Wallclock werden Zeilen nicht als `pfuture` markiert oder übersprungen | Go belässt `future=false`, `futureMax=0` und übernimmt die Archivzeile | BusyBox-AWK-Differentialtest, Fall `wall_ok=0` |
| Lokale Runtime-History wird beim Shell-Start nur anhand `wall_ok` und `wall_ep(uptime())` gefiltert | Go verwendet beim Attach den expliziten gecachten Wallclock-Kontext statt `now.Unix()` | `readHistoryArrayAtWall()` und Attach-Integrationstest |

Nicht abgenommen: vollständige Laufzeittestsuite, kompletter Race-Lauf,
Live-NSS-/PPE-/Router-Hardware und vollständige
Gesamtsystemparität.
