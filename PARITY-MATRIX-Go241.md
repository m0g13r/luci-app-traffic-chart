# Go241 – UCI-SQM-Diagnoseparität

| Shell-Verhalten | Go241-Portierung | Nachweis |
|---|---|---|
| `uci -q show sqm 2>/dev/null` schlägt fehl | Fehler bleibt still; keine zusätzliche stderr-Diagnose | `TestNSSQoSCheckInstancesSuppressesUCIQueryErrorsLikeShippedShell` |
| Jede `uci show`-Zeile mit `.enabled='1'` zählt | Jeder UCI-Listenwert wird separat geprüft und gezählt | `TestCountEnabledSQMInstancesMatchesBusyBoxGrepForLists` |
| Treffer ist textuell exakt | `' 1 '` zählt nicht als `'1'` | BusyBox-Grep-Differentialtest |
| Mehrere aktivierte Werte in einer Liste | Jede passende Zeile wird gezählt, nicht nur eine Section | BusyBox-Grep-Differentialtest |

Geerbte Go240-Parität:

| Shell-Verhalten | Go-Portierung | Nachweis |
|---|---|---|
| Root-Qdisc bleibt bei fehlgeschlagenem Child-Add bestehen | Kein automatisches Rollback der `nsstbl`-Root-Qdisc | `TestNSSQdiscPartialInstallStateMatchesShippedShell` |
| DNS-Map-Restore erhält AWK-Traversal-/Eviction-Order | Inkrementelle Eintragung ohne wiederholten Map-Gesamtscan | `TestDNSCacheEvictionAndFlushOrderMatchBusyBoxAWK` |

Vollständige Ergebnisse: `CHANGES-Go241.md`. Vollständiger Race-Gesamtlauf
und reale NSS/PPE-Hardwareabnahme bleiben gesondert offen.
