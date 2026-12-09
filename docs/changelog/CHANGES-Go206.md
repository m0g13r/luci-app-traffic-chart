# Go206 – Domain-Updater: FETCH_TRIES-Fehlerpfad und jsonfilter-Paritaet

Go206 setzt auf Go205 auf und schliesst zwei im Go205-Aenderungsprotokoll noch
offene Downloader-/Release-Metadaten-Abweichungen gegen das unveraenderte
`trafficchart-domains-update`.

## Ungueltige FETCH_TRIES-Werte im vollstaendigen Updater

Das Shell-Skript ruft `fetch()` in der linken Seite eines `||`-Listenblocks auf.
Damit bleibt `errexit` innerhalb der Funktion deaktiviert. Bei `FETCH_TRIES=0`
oder einem ungueltigen numerischen Operanden wird die Downloader-Schleife nicht
betreten; der anschliessende Zugriff auf das noch nicht gesetzte `rc` erzeugt
zwar unter `set -u` die originale ash-Diagnose, beendet aber nicht den gesamten
Updater an dieser Stelle. Die Funktion baut ihre leere/Whitespace-Diagnose,
schreibt `fetch.detail`, und der Aufrufer fuehrt `fail()` aus: State `FAILED`,
Logger-Meldung und Exitstatus 1.

Go bildet jetzt fuer jedes verfuegbare Tool die originalen Zeilen-/Parameter-
Diagnosen nach, startet bei null/ungueltigen Versuchen keinen Downloader,
schreibt den gleichen `fetch.detail`-Inhalt und gibt den Fehler ueber den
entsprechenden FAILED-Statuspfad zurueck. `domainUpdateFailure` traegt den
Shell-Exitstatus 1 ohne zusaetzliche Go-Logzeile. Die Diagnose verwendet den
festen installierten Helper-Pfad und die Quellzeilen des Originalskripts.

- Unit-Differential: `TestDomainFetcherInvalidRetryCountMatchesBusyBoxAshOrList`
  vergleicht die aus dem Original extrahierten Funktionen unter BusyBox `ash`
  fuer `0`, `+0`, `-1`, Text, Dezimalwerte, Ueberlauf und Whitespace-Faelle,
  einschliesslich gemischtem ASCII-Whitespace um einen gueltigen Wert.
- `TestDomainDownloaderInvalidRetryCountWithoutToolsMatchesShippedShell`
  vergleicht den fehlenden-Downloader-Fall fuer Metadaten und Assets auch bei
  `FETCH_TRIES=0`; ohne verfuegbares Tool darf der Retry-Fehlerpfad nicht
  ausgefuehrt und die spezifische Originalmeldung nicht ueberschrieben werden.
- Vollstaendiger chroot-E2E: `TestDomainUpdaterInvalidFetchTriesAbortMatchesShippedShell`
  vergleicht Shell und Go mit `FETCH_TRIES=0`: Exitstatus, stderr, relevante
  State-Felder und Bereinigung des temporaeren Workspace.

## Release-Asset-IDs ueber die originale jsonfilter-CLI

Die Go-JSON-Decodierung wurde durch die beiden originalen Ausdruecke ersetzt:

- `@.assets[@.name="dlc.dat_plain.yml"].id`
- `@.assets[@.name="dlc.dat_plain.yml.sha256sum"].id`

Go prueft vor dem Metadaten-Download, dass `jsonfilter` im PATH vorhanden ist.
Danach wird `jsonfilter -i FILE -e EXPR` ausgefuehrt. stderr wird verworfen,
der Exitstatus wie beim Shell-`|| true` ignoriert und nur abschliessendes LF aus
der stdout-Command-Substitution entfernt. Fuehrende Leerzeichen/CR und mehrere
Treffer bleiben erhalten und werden anschliessend durch dieselbe reine
Dezimalziffernpruefung des Shell-`case` validiert. Asset-IDs bleiben Strings;
Go normalisiert weder fuehrende Nullen noch andere Zeichen.

Differential-/Regressionsnachweise:

- `TestDomainJSONFilterCommandSubstitutionMatchesShell` prueft argv, ignorierten
  stderr-/Exitstatus und das exakte Command-Substitution-Trim-Verhalten.
- `TestDomainUpdateUsesJsonfilterIDsWithoutNumericNormalization` prueft die
  unveraenderte Uebernahme der ID-Texte in die Asset-URLs.
- `TestDomainUpdateRejectsMultipleJsonfilterMatchesLikeShell` prueft, dass
  mehrere newline-getrennte Treffer nicht als eine ID akzeptiert werden.
- `TestDomainUpdateRequiresJsonfilterBeforeMetadataDownload` prueft den
  fehlenden Befehl und den ausbleibenden Metadaten-Request.
- `TestDomainUpdaterFullRunMatchesShippedShell` vergleicht weiterhin einen
  vollstaendigen erfolgreichen Update-Lauf in getrennten chroot-Roots.

## Verifikation Go206

Bestanden:

- Gesamte fokussierte Domain-Updater-/Downloader-/Parser-Testgruppe:
  `go test ./internal/traffic -run 'Test(Domain|AWKDomain|CompileDomain)'`.
- Dieselbe Domain-Updater-Gruppe mit Race Detector.
- Vollstaendiger Updater-Erfolgs-E2E und ungueltiger-`FETCH_TRIES`-E2E separat.
- Alle jsonfilter-/Invalid-Retry-Tests sowie die BusyBox-ash-Differentialtests,
  einschliesslich des neuen no-tool-Falls fuer beide Downloadarten.
- `go test ./cmd/trafficchartd`.
- `go test ./... -run '^$'` (Testkompilierung aller Pakete).
- `go vet ./...` und `go build ./...`.
- Statische Linux-Cross-Builds: amd64, arm64, armv7 und MIPSLE-softfloat.
- `make verify-layout`, POSIX-`sh -n` und BusyBox-`ash -n` des Init-Skripts.
- `make install` in einen frischen Staging-Root; beide installierten Symlinks
  (`trafficchart-domains-update` und `rpcd/luci.trafficchart`) zeigen auf das
  statisch gebaute `trafficchartd`.

Nicht vollstaendig nachgewiesen:

- `go test ./...` ist in diesem Lauf nicht beendet worden. Ein breiter
  RPC-Testlauf wurde nach Erreichen des Zeitlimits abgebrochen; gezielte
  Domain-Updater- und `trafficchartd`-Tests bestanden separat.
- Die konkrete OpenWrt-Version von `jsonfilter` und die installierten
  `uclient-fetch`-/`wget`-/`curl`-/`timeout`-Versionen wurden nicht auf einem
  Router getestet. Die Aufrufargumente und Shell-Semantik wurden mit
  kontrollierten CLI-Fixtures und BusyBox-Referenzfunktionen verglichen.
- Reale Netzwerk-/TLS-/Redirecttests und Router-/NSS-Hardwareabnahme stehen aus.

Go206 ist ein weiterer verifizierter Zwischenstand, keine abgeschlossene
funktionale 1:1-Abnahme.
