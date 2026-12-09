# Paritaetsmatrix Go220 – `glog_msg()`-Call-Sites

| Originalverhalten | Go220-Portierung | Nachweis / Grenze |
|---|---|---|
| globaler `nglog`-Zaehler, maximal 50 Meldungen im Daemonleben | ein `Aggregator.glogMessage()`-Zaehler fuer alle Diagnosepfade; Reset loescht ihn nicht | `TestResetAndLoadSaturationUseSharedOriginalGlogBudget`; Wi-Fi/Table-full Budgettest |
| Device-Merge nach Adressaufloesung | Meldung nach erfolgreichem Merge | `TestResolvedDeviceMergeEmitsOriginalGlogDiagnostic`; bestehender Device-Merge-Test |
| Wi-Fi-Counter-Ausfall, einmal je 60s | Text, Logger-Tag, 60s-Rate-Limit und globales Budget | `TestWiFiUnavailableWarningMatchesShellRateLimitAndGlobalGuardBudget` |
| Table-full-Meldung je Grund mit Poll-Rate-Limit | bestehendes tableFull-Rate-Limit plus gemeinsamer 50er-Zaehler | Shared-Budgettest |
| Counter-Rueckgang bei langem Flow | signierte `d1/d2/q1/q2`-Deltas; kein Log bei Forced-Reset/kleinem neuen Flow | `TestFlowCounterAndAdoptionDiagnosticsMatchOriginalGlog`; bestehende Flow-Rollback-/TCP-State-Tests |
| erstmals beobachteter grosser Flow | Adopt-Meldung vor Baseline-Nullsetzung | `TestFlowCounterAndAdoptionDiagnosticsMatchOriginalGlog` |
| kurzer Conntrack-Pass | nur bei Erholung im folgenden Pass auf mindestens 80%; ein-passiger Marker | `TestShortConntrackRecoveryDiagnosticMatchesOriginalGlog` |
| `reset_history` | Meldung nach Reset; `nglog`-Budget bleibt bestehen | `TestResetAndLoadSaturationUseSharedOriginalGlogBudget`; RPC-Reset-E2E |
| Persistence-Ziel erfolgreich verfuegbar | Meldung nach Attach | `TestPersistenceAvailabilityAndWriteFailureEmitOriginalGlogDiagnostics` |
| Persistence-Append/Replace fehlgeschlagen | spezifische Meldung nur bei Fehler des externen Schreibhelfers | gleicher Test: lokaler JSON-Fehler ohne Meldung, Helper-Exit 17 mit Meldung |
| fuenfter aufeinanderfolgender saturierter Poll | originaler Text ueber gemeinsamen Logger | `TestResetAndLoadSaturationUseSharedOriginalGlogBudget`; `TestPollSchedulerClampsWaitAndReportsSaturationAfterThreePolls` |
| Logger-Vertrag | `logger -t trafficchart`, `guard: `, stdout geerbt, stderr verworfen, Fehler ignoriert | `TestAggregatorGuardLoggerMatchesShellLoggerTagAndStreams` |

## Verifikationsumfang

Bestanden: gezielte Flow-/Device-/Reset-/Persistence-/Wi-Fi-/Scheduler-Tests,
RPC-Reset-End-to-End-Test mit acht Subtests, fokussierter Race-Lauf,
Testpaket-Kompilierung, Vet, nativer Build, amd64/arm64/armv7/MIPSLE-softfloat
Cross-Builds, OpenWrt-Layout, Init-Shellsyntax und frisches Install-Staging.

Nicht abgeschlossen: vollstaendige `go test ./...`-Laufzeitsuite (breiter Lauf
am aeusseren Zeitlimit beendet), reale Router-/ath11k-/NSS-/PPE-Hardwaretests
und Gesamtparitaet aller weiteren Produktivpfade. Go220 ist kein
Gesamtparitaetsnachweis.
