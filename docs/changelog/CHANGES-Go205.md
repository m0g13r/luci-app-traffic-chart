# Go205 – Domain-Updater: Shell-Downloader-Fallbacks

Go205 setzt auf Go204 auf und ersetzt den verbliebenen nativen `net/http`-
Downloadpfad durch die originalen OpenWrt-Downloadprogramme. Die Auswahl,
Argumente, Wiederholungen und Fehlerdiagnosen folgen jetzt den Funktionen
`run_fetch()`, `fetch()`, `fetch_asset()` und `fetch_note()` aus dem
unveraenderten `trafficchart-domains-update`.

## Downloader-Auswahl und Originalargumente

Fuer Release-Metadaten wird in der Reihenfolge
`uclient-fetch` -> `wget` -> `curl` gesucht. Fuer GitHub-Asset-Bodies wird
`wget` wie im Original ausgelassen; die Reihenfolge ist
`uclient-fetch` -> `curl`.

Die Argumentlisten wurden wortgetreu portiert:

- Metadaten: `uclient-fetch -T 20 -O DST URL` und
  `wget -T 20 -O DST URL`.
- Metadaten mit curl: `curl -fsSL --connect-timeout 15 --max-time 90 -o DST URL`.
- Assets mit uclient-fetch: `--header=Accept: application/octet-stream -T 45 -O DST URL`.
- Assets mit curl: `-fsSL -H 'Accept: application/octet-stream' --connect-timeout 15 --max-time 90 -o DST URL`.

Go fuehrt die Programme ueber `/bin/sh` mit dem originalen `run_fetch()`-
Wrapper aus. Die feste 100-Sekunden-Grenze (`timeout 100`) und das
Dateigroessenlimit `ulimit -f 131072` (64 MiB in 512-Byte-Bloecken) bleiben
aktiv. Nach jedem fehlgeschlagenen Versuch wird wie im Shell-Skript das
externe `sleep 2` ausgefuehrt – auch nach dem letzten Versuch eines Tools.
Vor jedem Versuch wird das Ziel mit `rm -f`-Semantik entfernt. Ein erfolgreicher
Downloader wird nur akzeptiert, wenn die Zieldatei nicht leer ist und die
64-MiB-Grenze nicht ueberschreitet.

## Fehlerdiagnosen und Status

stderr jedes Werkzeugs wird wie im Original nach `fetch.one` umgeleitet.
`fetch_note()` behaelt die letzten beiden nicht-leeren Zeilen, behandelt CR
wie einen weiteren Zeilentrenner, kuerzt auf 160 Bytes und fuegt bei Exitcode
null die Dateigroesse an. Diese Groesse wird wie im Original mit `wc -c` und
nicht mit `stat` ermittelt. Dadurch stimmt auch der Verzeichnisfall, bei dem
BusyBox-`wc` vor einem Lesefehler bereits `0` ausgibt und `|| echo 0` den
zweiten Wert anhaengt. Der BusyBox-`cut -c`-Sonderfall fuer NUL-Bytes wird
ebenfalls nachgebildet: Ein NUL im ausgewaehlten Text erzeugt dort einen
Zeilenumbruch. Die zusammengefasste Diagnose wird mit der originalen
400-Zeichen-Grenze in `fetch.detail` geschrieben und auf stderr ausgegeben.
Die TLS-Schluesselwortsuche folgt dem ASCII-/C-Locale-Verhalten des originalen
`grep -qiE`, nicht der Unicode-Fallfaltung. Nur der Metadatenpfad ergaenzt den
TLS-/CA-Bundle-Hinweis; der Asset-Pfad verwendet die kuerzere Originaldiagnose.
Auch der Fall ohne verfuegbares Downloadprogramm ist fuer Metadaten und Assets
getrennt portiert.

Die Exitstatus-Semantik eines signalbeendeten Downloaders wurde direkt gegen
BusyBox `ash` verglichen. Ebenso ist der direkte `run_fetch()`-Pfad ohne
verfuegbares `timeout` und die geerbte Dateigroessenbegrenzung getestet.

## Originale feste Konfiguration

Der produktive Updater verwendet weiterhin ausschliesslich die fest
verdrahteten Originalwerte fuer Cacheverzeichnis, Lockdatei, GitHub-API-Basis
und Mindestzahl gueltiger Regeln. Go-only `TC_DOMAIN_*`-Pfad-/API-/Schwellen-
Overrides wurden aus dem produktiven Pfad entfernt. Tests erhalten temporaere
Werte nur noch ueber die interne, nicht exportierte
`updateDomainDatabaseWithOptions()`-Abhaengigkeit.

`FETCH_TRIES` bleibt die vom Shell-Skript vorgesehene Umgebungsvariable.
Unset/leer bedeutet drei Versuche; Vorzeichen, fuehrende Nullen und
ASCII-Whitespace werden entsprechend der BusyBox-`test -lt`-Schleife
interpretiert.

## Neue Differentialtests

Die Go-Aufrufe werden mit den aus dem Originalskript extrahierten Shell-
Funktionen unter BusyBox verglichen. Fake-Downloadprogramme zeichnen argv,
Reihenfolge, Wiederholungen und Dateiinhalte auf; die Shell-Referenz nutzt
BusyBox-Applets statt Host-`sed`/`cut`-Implementierungen.

- `TestDomainDownloaderOrderAndArgumentsMatchShippedShell`
- `TestDomainDownloaderFallbackAndRetryOrder`
- `TestDomainDownloaderAssetSkipsWgetAndUsesAcceptHeader`
- `TestDomainFetchNoteMatchesBusyBoxShell` (einschliesslich Verzeichnis-/`wc`-Fehler und NUL-Byte/`cut`-Randfall)
- `TestDomainDownloaderNoToolProducesOriginalDiagnostic`
- `TestDomainDownloaderFailureDiagnosticsMatchShippedShell`
- `TestDomainAssetDownloaderFailureDiagnosticsMatchShippedShell`
- `TestDomainAssetDownloaderMissingDiagnosticMatchesShippedShell`
- `TestDomainDownloaderSignalExitCodeMatchesShippedShell`
- `TestDomainDownloaderFileLimitMatchesShippedShell`
- `TestDomainFetchTLSHintUsesPOSIXCLOCALECaseFolding`
- `TestDomainFetchAttemptsMatchesBusyBoxShell`
- `TestDomainFetcherInvalidRetryCountMatchesBusyBoxAshOrList`
- `TestDomainUpdaterFullRunMatchesShippedShell`

## Verifikation Go205

Bestanden:

- Fokussierter Domain-Updater-/Downloader-/Parser-Testblock einschliesslich
  der Shell-Differentialtests und des vollstaendigen Updater-Erfolgs-E2E-Tests.
- Gezielter Race-Lauf fuer Downloader-Auswahl, Fehlerdiagnosen, Asset-Fallback,
  Retry-Konfiguration und `fetch_note()`.
- RPC-End-to-End-Regressionen (`go test ./internal/traffic -run '^TestRPC'`).
- History- und Persistence-Regressionen (separater fokussierter Testfilter).
- `go vet ./...`.
- `go test ./... -run '^$'` (Testkompilierung aller Pakete).
- `go build ./...`.
- Statische Linux-Cross-Builds: amd64, arm64, armv7 und MIPSLE-softfloat.
- `make verify-layout`, POSIX-`sh -n` und BusyBox-`ash -n` fuer das Init-Skript.
- `make install` in einen frischen Staging-Root; der installierte
  `trafficchart-domains-update`-Symlink wurde innerhalb eines chroot bis zum
  Go-Helper dispatcht.

Nicht vollstaendig nachgewiesen:

- Die vollstaendige `go test ./...`-Suite wurde in diesem Stand nicht beendet.
- Der breite Race-Lauf ueber Downloader, Parser und RPC ueberschritt das
  Zeitlimit; der gezielte Downloader-Race-Lauf bestand.
- Reale OpenWrt-Netzwerk-/TLS-/Redirecttests und Router-/NSS-Hardwaretests
  stehen aus.

## Noch offene Paritaetsdetails

- Die Werkzeugauswahl und Prozesssemantik wurden mit kontrollierten
  Downloadprogrammen und echten BusyBox-Applets verglichen. Ein Live-Test der
  konkret installierten OpenWrt-Versionen von `uclient-fetch`, `wget`, `curl`,
  `timeout` und `jsonfilter` ueber reale GitHub-Redirects/TLS-Verbindungen
  steht weiterhin aus.
- Router-/NSS-Hardwaretests und die vollstaendige `go test ./...`-Abnahme
  stehen aus; der breite Race-Lauf wurde nicht vollstaendig abgeschlossen.

Go205 ist ein weiterer ueberpruefter Zwischenstand, keine abgeschlossene
funktionale 1:1-Abnahme.
