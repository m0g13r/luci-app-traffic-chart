# Go218 – Netify-Neustart nach Filteränderung wie im Shell-Original

Go218 korrigiert den Netify-Service-Lifecycle und zwei Randfälle bei der
`attr_ports`-Liste.

## Neustart statt SIGHUP-Reload

Das unveränderte `traffic-chart_original/trafficchart` versucht die UCI-
Mutation und `uci commit netifyd` und führt danach den Befehl
`/etc/init.d/netifyd restart` asynchron im Hintergrund aus, sofern das Init-
Skript ausführbar ist. Die UCI-Exitcodes werden dabei nicht geprüft. Go217 hatte stattdessen `service.signal` ohne explizites
Signal aufgerufen. procd verwendet hierfür standardmäßig `SIGHUP`; Netify
unterscheidet einen HUP-Reload ausdrücklich von Stop/Start bzw. Restart.

Go218 versucht `uci set` und anschließend `uci commit` über die ubus-UCI-API
und führt danach denselben `/etc/init.d/netifyd restart`-Aufruf asynchron aus. Wie bei einer asynchronen
Liste im nicht-interaktiven BusyBox-`sh` wird stdin auf `/dev/null` gelegt;
stdout/stderr werden ebenfalls nach `/dev/null` umgeleitet. Ein Hintergrund-
Wait reapt das Kind später ohne den Service-Start zu blockieren; `Process.Release`
würde das beendete Kind andernfalls als Zombie am langlebigen Go-Daemon hängen
lassen. Unmittelbar vor dem Start wird auch die originale Meldung über
`logger -t trafficchart` ausgegeben. Der Logger-Aufruf erbt stdin/stdout/stderr
wie der Vordergrund-Shellbefehl; auch bei einem Logger-Fehler läuft der Ablauf
weiter. Fehlt das optionale Init-Skript oder ist es nicht ausführbar, bleibt die
Neustartaktion ein No-op.

## `attr_ports`-Duplikate und Logger-Parität

Der Shell-Loop verarbeitet jeden Port-Eintrag der Reihe nach und entfernt
keine Duplikate. Go hatte wiederholte Einträge zuvor dedupliziert. Go218
bewahrt doppelte `attr_ports`-Werte jetzt sowohl im Filter-Suffix als auch in
der Logger-Meldung.

Die Logger-Meldung verwendet die bereits normalisierte Portliste in derselben
Form wie das Original:

`netifyd capture filter updated (excluded proxy ports: tcp port 3128 or tcp port 8443) - restarting netifyd`

Wenn keine gültigen, nicht-infrastrukturellen Ports übrig bleiben, wird
`excluded proxy ports: none` ausgegeben.

Die Filterentscheidung selbst bleibt unverändert: Wenn `internal_if` bereits
dem gewünschten Filter entspricht, gibt es weder UCI-Schreibzugriffe noch
Logger-Meldung oder Neustart. Der Shell-Code prüft die Exitcodes von
`uci delete`, `uci add_list` und `uci commit` nicht und endet ausdrücklich mit
`return 0`. Go versucht deshalb `uci commit` auch nach einem fehlgeschlagenen
`set` und führt Logger sowie Neustart auch nach einem fehlgeschlagenen Commit
weiter aus. Auch ein Fehler beim Starten des asynchronen Init-Skripts wird
nicht in den Startup-Rückgabewert übernommen. Eine UCI-Schreibstörung kann
damit – wie im Original – dazu führen, dass Netify trotz unverändert
persistierter Konfiguration neu gestartet wird.

## Neue Tests

- `TestStartNetifyServiceRestartSkipsMissingOrNonExecutableOptionalScript`
- `TestStartNetifyServiceRestartExecutesRestartAsynchronously` (nicht blockierender
  Start und anschließendes Reaping der Kind-PID)
- `TestStartNetifyServiceRestartMatchesBusyBoxAsyncStdin`
- `TestLogNetifyFilterUpdatedPreservesShellOutputStreams`
- `TestRunNetifyFilterUsesNativeUbusUCISetCommitThenRestart`
- `TestRunNetifyFilterDoesNotRestartWhenFilterIsUnchanged`
- `TestRunNetifyFilterIgnoresAsyncRestartLaunchFailureLikeShellReturnZero`
- `TestRunNetifyFilterContinuesToCommitAndRestartAfterUCIWriteFailures`
- `TestShippedNetifyFilterContinuesAfterUCICommandFailures` (BusyBox-Ausführung
des unveränderten Shell-Helpers mit fehlschlagenden UCI-Kommandos)
- `TestNormalizedNetifyProxyPortsMatchesShippedShellIFSLoop`

Die Shell-IFS-Differentialfixture prüft wiederholte Portwerte. Der UCI-/Neustart-
Integrationstest prüft die exakte Filterliste mit Duplikat sowie Logger-Tag,
Meldung und deren Reihenfolge vor dem Neustart. Ein zusätzlicher BusyBox-Test
belegt, dass stdin für die asynchrone Shell-Liste `/dev/null` ist; derselbe
Test stellt Go-Prozess-stdin absichtlich auf eine lesbare Pipe und prüft, dass
der gestartete Netify-Prozess trotzdem nur EOF erhält. Der Async-Starttest hält
den Helper zunächst offen und prüft nach seiner Freigabe, dass der Hintergrund-
Wait die beendete Kind-PID tatsächlich reapt. Der Restart-Fehlertest prüft,
dass auch ein nicht startbares optionales Hintergrundkommando den expliziten
Shell-Rückgabewert `0` nicht überschreibt. Der UCI-Fehlertest führt das
Original unter BusyBox aus: Delete, `add_list` und Commit schlagen fehl, aber
Logger, Restart-Pfad und `return 0` werden trotzdem erreicht; der Go-Test
prüft beide ubus-Fehlerpunkte (`set` und `commit`).

## Verifikation Go218

Bestanden:

- fokussierte Netify-Filter-/Neustart-/Portnormalisierungstests normal und
  mit Race Detector, einschließlich BusyBox-stdin-Differentialtest;
- separate Testpaket-Kompilierung: `go test ./cmd/trafficchartd -run '^$'` und
  `go test ./internal/traffic -run '^$'`;
- `go vet ./...` und `CGO_ENABLED=0 go build ./...`;
- statische CGO-freie Linux-Cross-Builds für amd64, arm64, armv7 und
  MIPSLE-softfloat;
- `make verify-layout` und `sh -n ../openwrt/trafficchart`;
- frisches `make install DESTDIR=...`-Staging mit `trafficchartd`, rc.common-
  Adapter, rpcd-Symlink, Domain-Updater-Symlink, LuCI-Assets und SQM-Dateien.

Die vollständige `go test ./... -count=1 -timeout=240s`-Laufzeitsuite wurde
nicht abgeschlossen: Der äußere Ausführungsdeckel beendete den Lauf nach dem
`cmd/trafficchartd`-Paket, bevor `internal/traffic` ein Ergebnis lieferte. Sie
wird deshalb nicht als bestanden ausgewiesen. Reale OpenWrt-/Netify-/NSS-/PPE-
Laufzeit- und Hardwaretests bleiben offen. Go218 ist ein konkreter
Paritätsschritt, keine vollständige funktionale 1:1-Systemabnahme.
