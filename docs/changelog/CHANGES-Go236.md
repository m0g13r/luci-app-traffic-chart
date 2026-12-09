# Go236 – deterministischer Shell-Differentialtest-Barrier und ash-errno-Text

## Korrekturen

### 1. Aggregator-Differentialtests synchronisieren Poll-Abschluss vollständig

Der kontrollierte BusyBox-AWK-Test ersetzt ausschließlich den echten
Hauptloop-Schlaf durch `sleep 0.01`. Der Sleep-Wrapper markiert den Eintritt in
diesen Poll-Wartepunkt und blockiert anschließend auf einer separaten
Freigabedatei. Der Go-Test-Harness wartet auf den Marker, veröffentlicht erst
dann die nächste logische `/proc/uptime`-Zeit und den zugehörigen Conntrack-
Snapshot und gibt danach den AWK-Loop frei.

Damit kann der nächste Poll weder vor dem Ende der vorherigen Poll-Berechnung
noch vor dem Snapshot-Wechsel beginnen. Der unabhängige `sleep 30` des
Memory-Watchers wird unverändert an BusyBox weitergereicht und kann den
Handshake nicht auslösen. Die logische Uhr schreitet weiterhin exakt um eine
Sekunde pro Poll fort; verkürzt wurde nur die reale Wartezeit des Test-Fixtures.
Kein Seed und keine fachliche Assertion wurde entfernt.

### 2. Unbekannte ash-Redirect-Errnos ohne Go-Pfadpräfix

`domainShellRedirectError()` entfernt bei nicht explizit aufgelisteten
`*os.PathError`-Fehlern jetzt ebenfalls den Go-Operations-/Pfadpräfix und gibt
den zugrunde liegenden strerror-Text aus. Beispielsweise wird `EMFILE` als
`Too many open files` und nicht als `open /path: too many open files`
formatiert. Die bisherigen expliziten Zuordnungen bleiben bestehen.

## Regressionen und Differentialtests

- `go test ./internal/traffic -run '^TestAggregatorSeed'`: gesamte
  Aggregator-Seedgruppe bestanden.
- `go test -race ./internal/traffic -run '^TestAggregatorSeed'`: gesamte
  Aggregator-Seedgruppe gemeinsam bestanden (20,156 s).
- Downloader-/Fetch-/Redirect-Gruppe normal und mit `-race` bestanden;
  inklusive des bytegenauen BusyBox-ash-Vergleichs für `2>fetch.one` und des
  `EMFILE`-Fallback-Tests.
- Die acht Domain-Updater-Lifecycle-Tests bestanden in kleineren Gruppen und
  gemeinsam. Der gemeinsame E2E-Lauf (Full Run, Invalid Fetch Tries, SHA-256,
  Backup-Fehler, Publish-Rename-Fehler und SIGTERM/SIGKILL) endete mit PASS in
  36,75 Sekunden.

## Build- und Paketprüfungen

- `go test ./... -run '^$'`: bestanden (alle Testpakete kompilieren).
- `go build ./...`: bestanden.
- `go vet ./...`: bestanden.
- `make verify-layout`: bestanden.
- Shellsyntax und beide LuCI-JavaScript-Syntaxprüfungen: bestanden.
- Statische Cross-Builds: linux/amd64, linux/arm64, linux/armv7 und
  linux/mipsle-softfloat bestanden.
- OpenWrt-Install-Staging in separatem `DESTDIR`: bestanden.

## Vollständiger Testlauf Go236

`go test ./... -count=1` wurde vollständig abgeschlossen (Exitcode 0):

- `cmd/trafficchartd`: 0,014 s.
- `internal/traffic`: 120,313 s.
- 1.081 Testfunktionen bestanden.
- 2.595 PASS-Ereignisse einschließlich Untertests.
- 0 fehlgeschlagene Tests; 5 explizite Skips.

Ein vollständiger Race-Gesamtlauf und reale OpenWrt-/NSS-/PPE-Hardwaretests
sind nicht als abgenommen ausgewiesen. Vollständige funktionale
1:1-Systemparität ist weiterhin nicht behauptet.
