# Go240 – NSS-Qdisc-Partial-Install

| Shell-Verhalten | Go240-Portierung | Nachweis |
|---|---|---|
| `add_nsstbl()` wird vor `add_nssfq_codel()` ausgeführt | Root und Child werden in derselben Reihenfolge über `installNSSQdiscPair()` angelegt | `TestNSSQdiscPartialInstallStateMatchesShippedShell` |
| Root-Add schlägt fehl | Child-Add wird nicht versucht | BusyBox-ash-Differentialtest, Root-Fehlerfall |
| Child-Add schlägt nach erfolgreichem Root-Add fehl | Fehlerstatus wird zurückgegeben; Root-Qdisc bleibt bestehen, kein Rollback | BusyBox-ash-Differentialtest, Child-Fehlerfall |
| Egress-Install schlägt fehl | Ingress-Install wird weiterhin versucht; erfolgreicher Ingress wird nach einer Sekunde hochgesetzt | `TestNSSQoSStartKeepsEgressRootAfterLeafFailureAndContinuesIngress` |

Die vollständige Verifikation wird im Änderungsprotokoll `CHANGES-Go240.md`
festgehalten. Dieser Schritt belegt die konkrete Qdisc-Partial-Install-Semantik,
nicht die vollständige funktionale 1:1-Parität des Gesamtsystems.

| DNS-Restore-Verhalten | Go240-Portierung | Nachweis |
|---|---|---|
| Jeder wiederhergestellte Eintrag wird in BusyBox-AWK-Traversalreihenfolge eingetragen | Inkrementelles `rememberEntryOrder()`; vollständige Reparatur bleibt vor Eviction/Flush verfügbar | `TestDNSCacheEvictionAndFlushOrderMatchBusyBoxAWK` |

Die inkrementelle Eintragung bewahrt die vom BusyBox-Differentialtest
festgelegte Victim-/Flush-Reihenfolge und vermeidet den vorherigen
quadratischen Restore-Aufwand.
