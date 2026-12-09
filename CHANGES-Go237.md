# Go237 – `fetch.detail`-Redirects und Domain-Updater-Abbruchzustand

## Gefundene Shell-Abweichung

Der Domain-Updater verwendet zwei unterschiedliche Shell-Redirections für
`fetch.detail`, die BusyBox-ash unterschiedlich behandelt:

1. Das initiale `: > "$TMPDIR/fetch.detail"` ist ein Redirect auf das
   Null-Builtin. Scheitert das Öffnen, beendet ash den Prozess fatal. Der
   Downloader wird nicht aufgerufen; der EXIT-Trap schreibt bei gesetztem
   `STATE_RUNNING` den generischen FAILED-Zustand mit dem tatsächlichen
   Exitstatus und ohne den normalen `fail()`-Logger.
2. Das abschließende `echo "$detail" > "$TMPDIR/fetch.detail"` ist dagegen
   kein fataler Shell-Abbruch. Bei einem fehlgeschlagenen Öffnen meldet ash
   `can't create`, führt danach `echo "$detail" >&2` aus und kehrt mit Fehler
   zurück. Der aufrufende Block liest `fetch.detail` anschließend mit
   `cat ... 2>/dev/null || true`; wenn die Datei nicht lesbar ist, ist der
   Detailtext für die FAILED-Meldung leer.

Go hatte zuvor beide Fälle als unmittelbare `os.WriteFile`-Fehler behandelt.
Das veränderte Downloader-Ausführung, stderr, State-Meldung, Logger-Verhalten
und den von der Aufrufebene übernommenen Detailtext.

## Korrekturen

- Das initiale Öffnen/Trunkieren verwendet jetzt dieselbe Open-/Truncate-
  Operation. Ein Fehler erzeugt die ash-kompatible `can't create`-Diagnose und
  einen typisierten `domainShellAbortError` mit Exitstatus 1. Alle drei Fetch-
  Aufrufstellen (Release-Metadaten, YAML-Asset und Checksum-Asset) leiten ihn
  in den EXIT-Cleanup-Pfad weiter.
- Der Cleanup-Pfad schreibt `FAILED` nur bei aktivem `STATE_RUNNING`, verwendet
  den aktuellen Zeitpunkt des Abbruchs für `last_attempt` und ruft – wie der
  Shell-EXIT-Trap – nicht den normalen `fail()`-Logger auf. Trapped Signals
  verwenden denselben Pfad weiterhin mit Status 143.
- Das abschließende Detail-Redirect unterscheidet Open- von Write-Fehlern:
  Open-Fehler geben `ash: can't create ...` aus; Schreib-/Close-Fehler geben
  `ash: write error: ...` aus. Die Diagnose wird danach wie im Shell-Original
  weiterhin auf stderr ausgegeben.
- Wenn `fetch.detail` nach einem fehlgeschlagenen finalen Redirect nicht
  verfügbar ist, wird der leere Wert des späteren
  `cat ... 2>/dev/null || true`-Aufrufs an die Aufrufebene weitergegeben.
  `domainFetchDetailSuffix()` bildet `${detail:+ - $detail}` ab und fügt bei
  leerem Detail keinen leeren Trennersuffix hinzu.

## Differential- und Regressionstests

- `TestDomainFetcherDetailRedirectFailuresMatchShippedShell`: initiales
  fatales `: >` und späteres nicht-fatales `echo >` werden gegen die
  unveränderten BusyBox-ash-Funktionen verglichen (Exitstatus, stderr und
  Downloader-Aufruf).
- `TestDomainFetchDetailSuffixMatchesShellParameterExpansion`: leerer,
  normaler und whitespace-only Detailwert werden mit der Shell-Expansion
  verglichen.
- Bestehende Tests für `2>fetch.one`, unbekannte Redirect-Errnos und
  Downloader-Fallback bleiben grün.

## Verifikation Go237

- `go test ./... -count=1 -timeout=260s`: PASS, Exitcode 0; `cmd/trafficchartd`
  0,016 s, `internal/traffic` 158,668 s.
- Domain-Fetch-/Redirect-Gruppe einschließlich der neuen Fälle mit `-race`:
  PASS.
- `go vet ./...`, `go build ./...` und `go test ./... -run '^$'`: PASS.
- `make verify-layout`, Init-Shellsyntax und beide LuCI-JavaScript-
  Syntaxprüfungen: PASS.
- Statische CGO-freie Cross-Builds: linux/amd64, linux/arm64, linux/armv7 und
  linux/mipsle-softfloat: PASS.
- Vollständiges OpenWrt-Install-Staging in separatem `DESTDIR`: PASS.

Ein vollständiger Race-Lauf und reale OpenWrt-/NSS-/PPE-Hardwaretests sind
nicht als abgenommen ausgewiesen. Go237 ist ein weiterer Paritätsschritt und
kein Nachweis vollständiger funktionaler 1:1-Systemparität.
