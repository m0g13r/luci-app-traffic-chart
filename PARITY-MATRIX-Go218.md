# Paritätsmatrix Go218 – Netify-Service-Neustart und Filter-Portliste

| Shell-Verhalten | Go218 | Differential-/Regressionstest |
|---|---|---|
| `internal_if` wird nur bei tatsächlicher Änderung angepasst | keine UCI-Änderung, Logger-Meldung oder Neustart bei identischem Filter | `TestRunNetifyFilterDoesNotRestartWhenFilterIsUnchanged` |
| erst UCI-Mutation, dann `uci commit netifyd` | `set`-Fehler stoppt Commit nicht; Commit-Fehler stoppt Logger/Restart nicht; Rückgabe bleibt best-effort | `TestRunNetifyFilterContinuesToCommitAndRestartAfterUCIWriteFailures`; `TestShippedNetifyFilterContinuesAfterUCICommandFailures` |
| nach den UCI-Versuchen `/etc/init.d/netifyd restart` im Hintergrund | derselbe Init-Aufruf wird auch nach UCI-Fehlern asynchron gestartet; Exit wird ohne Blockieren des Startup-Pfads gereapt; Startfehler überschreibt `return 0` nicht | `TestStartNetifyServiceRestartExecutesRestartAsynchronously`; `TestRunNetifyFilterIgnoresAsyncRestartLaunchFailureLikeShellReturnZero`; UCI-Fehler-Regression |
| Restart-Ein-/Ausgabe | stdin, stdout und stderr werden wie beim BusyBox-Hintergrundjob nach `/dev/null` gelegt | `TestStartNetifyServiceRestartMatchesBusyBoxAsyncStdin` und asynchroner Init-Script-Test |
| Update-Logger | originale `logger -t trafficchart`-Meldung mit Tag/Text; stdin/stdout/stderr werden geerbt, Logger-Fehler stoppen den Ablauf nicht | exakte Logger-Argument-Assertion; `TestLogNetifyFilterUpdatedPreservesShellOutputStreams` |
| wiederholte `attr_ports`-Werte | doppelte Portwerte bleiben in Filter-Suffix und Logger erhalten | `TestNormalizedNetifyProxyPortsMatchesShippedShellIFSLoop`; UCI-/Restart-Test |
| optionales Init-Skript | fehlend/nicht ausführbar ist No-op wie `[ -x ... ]` | `TestStartNetifyServiceRestartSkipsMissingOrNonExecutableOptionalScript` |
| UCI-Fehler | `set`-/Commit-Fehler stoppen den Shell-Ablauf nicht; Logger und Restart werden trotzdem ausgeführt | `TestRunNetifyFilterContinuesToCommitAndRestartAfterUCIWriteFailures`; BusyBox-Referenztest |

## Build-/Paketnachweise

Bestanden: fokussierte Netify-Filter-/Restart-Tests normal und mit Race
Detector, separate Testpaket-Kompilierung für `cmd/trafficchartd` und
`internal/traffic`, `go vet ./...`, nativer Build, statische amd64/arm64/armv7/MIPSLE-softfloat-
Cross-Builds, OpenWrt-Layout, Init-Shellsyntax und frisches Install-Staging
einschließlich rpcd- und Domain-Updater-Symlinks.

Die vollständige Laufzeittestsuite wurde durch das äußere Zeitlimit vor
Abschluss des `internal/traffic`-Pakets beendet. Reale OpenWrt-/Netify-/NSS-/PPE-
Hardwaretests bleiben offen. Details: `CHANGES-Go218.md`.
