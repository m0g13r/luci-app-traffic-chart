# Go236 – aktualisierte Paritätsmatrix

| Verhalten / Testinfrastruktur | Go236-Portierung | Nachweis |
|---|---|---|
| AWK-Poll muss vollständig abgeschlossen sein, bevor Test-Uptime und Conntrack-Eingabe umgeschaltet werden | BusyBox-Sleep-Wrapper schreibt einen dedizierten Marker und wartet auf eine explizite Freigabe des Go-Harness | vollständige `TestAggregatorSeed`-Gruppe |
| `trafficchart-common`-Memory-Watcher startet unabhängig `sleep 30` | nur der kontrollierte `sleep 0.01`-Pollpfad signalisiert; sonstige Sleeps werden direkt an BusyBox delegiert | Hold/Gone-, Late-Label- und Netify-Seed-Differentialtests |
| Der Differentialtest soll keine reale Sekunde pro logischer Poll-Sekunde warten | reale Wartezeit im Testfixture 10 ms; Fake-Uptime schreitet weiterhin exakt +1 s pro Poll fort | gesamte `TestAggregatorSeed`-Gruppe normal und gemeinsam mit `-race` bestanden |
| ash-Umleitungsfehler für nicht explizit gemappte Errnos | `*os.PathError` wird bis zum errno entpackt und ohne Go-Pfadpräfix formatiert | `TestDomainShellRedirectErrorUnwrapsPathError` (EMFILE) |
| Fehler bei `2>fetch.one` | Downloader wird nicht gestartet; ash-Diagnose, Exitstatus und `fetch.detail` stimmen überein | `TestDomainFetcherReportsDownloaderRedirectFailureLikeShell` |
| Domain-Updater-Lifecycle einschließlich Rollback, SIGTERM und SIGKILL | shell-/Go-E2E-Zustände, Dateien, Exitcodes und Restart-Verhalten stimmen überein | gemeinsamer Lifecycle-Lauf, PASS in 36,75 s |

## Status

`go test ./... -count=1` ist vollständig bestanden: Exitcode 0, 1.081
Testfunktionen, 2.595 PASS-Ereignisse einschließlich Untertests, keine
fehlgeschlagenen Tests und fünf explizite Skips. Die fokussierten
Differentialtests sowie Build-/Vet-/Layout-/Cross-Build-/Staging-Prüfungen
bestehen ebenfalls. Vollständiger Race-Gesamtlauf und reale Hardwareabnahme
bleiben offen. Diese Matrix ist kein Nachweis vollständiger funktionaler
1:1-Parität des Gesamtsystems.
