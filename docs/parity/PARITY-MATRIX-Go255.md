# PARITY-MATRIX-Go255

| Shell-Verhalten | Go255-Portierung | Nachweis |
|---|---|---|
| `wan_up` wird textuell exakt mit `true` verglichen | `jsonFilterText` plus Entfernen abschließender LF; keine boolesche Typannahme oder Case-Normalisierung | `TestNSSNetworkStatusUpFlagMatchesShellTextComparison`; BusyBox-ash-Differentialtest |
| Fehlender Status/ubus-/jsonfilter-Fehler bleibt durch `2>/dev/null` und `|| true` still | Statusfehler werden als leere Statusdaten behandelt, ohne Go-spezifische Statusdiagnose | `TestNSSWANWaitDiagnosticsAndFinalSleepMatchShippedShell` |
| Ready-Diagnose gibt tatsächliche erste IPv4-/IPv6-Textwerte aus; leere Familie wird `none` | Byte-/Textwert aus `[0].address` wird ausgegeben, nicht nur boolesche Präsenz | derselbe BusyBox-ash-Differentialtest |
| 24 erfolglose Checks, jeweils danach `sleep 5`, einschließlich des letzten Fehlversuchs | 24 Abfragen und 24 Sleeps; Rückkehr ohne Sleep bei erfolgreicher Adresse | `TestWaitForNSSWANAddressSleepsAfterEveryFailedAttempt`; `TestWaitForNSSWANAddressReturnsWithoutSleepingWhenReady`; Shell-Differentialtest |
| Statusabfrage schlägt fehl | Wie leere ubus-/jsonfilter-Ausgabe: normaler „not ready“-Zweig, weitere Versuche, keine Go-spezifische Fehlerdiagnose | `TestWaitForNSSWANAddressTreatsQueryErrorsAsSilentNotReady`; Shell-Differentialtest |
| Readiness wird durch erste IPv4- oder IPv6-Adresse bestimmt, unabhängig von `up` | bisherige Go254-Adressentscheidung bleibt unverändert | Go254 NSS-Differential- und Regressionstests |

Go255 schließt diese NSS-SQM-Wartepfad-Abweichungen. Die Matrix belegt keine
vollständige Gesamtsystemparität. SDK-, Hardware-, Lizenz- und weitere
Differential-Gates bleiben offen; siehe `CHANGES-Go255.md`.
