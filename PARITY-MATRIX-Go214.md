# Paritaetsmatrix Go214 – Persistenz-Timeout-Konfiguration

| Shell-Verhalten | Go214 | Differential-/Regressionstest |
|---|---|---|
| `tc_cfg PERSIST_TIMEOUT 10 int` liest `global.persist_timeout` | UCI-Option wird eingelesen | `TestLoadConfigReadsPersistTimeoutFromUCIUnlessEnvironmentOverrides` |
| Explizite Environment-Variable hat Vorrang vor UCI | `typedSetting` behaelt `tc_cfg`-Prioritaet | `TestLoadConfigReadsPersistTimeoutEnvironmentOverride`; `TestPersistTimeoutConfigMatchesShippedTCCfg` |
| UCI `int` validiert Ziffern und normalisiert fuehrende Nullen | identische Validierung/Kanonisierung | `TestPersistTimeoutConfigMatchesShippedTCCfg` |
| Shell-Normalisierung: Default 10, Minimum 3, Maximum 120 | `parsePersistTimeout` | `TestParsePersistTimeoutMatchesShellNormalization`; BusyBox-Differentialtest |
| `TOUT`/`TOUT4` nur bei erfolgreichem `command -v timeout` | Applet-Suche ueber Shell-PATH-Semantik | `TestLoadConfigDetectsMissingTimeoutAppletAndLogsWhenTargetsExist`; `TestLoadConfigRecognizesTimeoutAppletInPATH` |
| Kein Timeout-Applet: leerer `TOUT` und `TOUT4`, kein Zeitlimit | Helperprozess wartet ohne Deadline | `TestMissingTimeoutAppletLeavesHelperUnbounded` |
| Kein Timeout-Applet bei Persistenzzielen: Logger-Warnung, stderr verworfen | originale Meldung mit Tag `trafficchart` | `TestLoadConfigDetectsMissingTimeoutAppletAndLogsWhenTargetsExist` |
| Timeout-Applet vorhanden: normale Deadline; finaler Flush 4s | nach Ablauf SIGTERM; keine SIGKILL-Eskalation ohne `-k`; ein spaeterer erfolgreicher Helper-Exit bleibt erfolgreich | `TestPersistHelperProcessIsTerminatedAtDeadline`; `TestPersistHelperProcessDoesNotEscalatePastBusyBoxDefaultSIGTERM`; `TestPersistenceOperationTimeoutUsesFourSecondsForFinalFlush` |
| Helper-Argumente, stdout/stderr, Fehlerstatus | festes `persist`-Subkommando; stdout geerbt, stderr verworfen | `TestPersistHelperProcessPassesFixedArguments`; `TestPersistHelperProcessPropagatesNonzeroExit` |

Die BusyBox-Referenztests laufen gegen das unveraenderte
`traffic-chart_original/trafficchart-common`. Der finale Systemnachweis bleibt
offen: volle Projekttestsuite, reale OpenWrt-/NSS-/PPE-Hardware und reale
blockierte Netzwerk-Mounts sind nicht vollstaendig abgenommen.

## Build-/Paketnachweise

Bestanden: Testkompilierung aller Pakete, `go vet ./...`, `go build ./...`,
statische CGO-freie Linux-Cross-Builds fuer amd64/arm64/armv7/MIPSLE-softfloat,
`make verify-layout`, Init-Shellsyntax und Install-Staging. Die volle
Laufzeittestsuite sowie Router-/NSS-/PPE- und blockierte Netzwerk-Mount-Tests
sind nicht als bestanden ausgewiesen.
