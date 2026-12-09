# Go210 – Domain-Updater: Prozessabbruch, Signal-Trap und Wiederanlauf

Go210 setzt auf Go209 auf und portiert die beobachtbare Unterbrechungssemantik des
originalen `trafficchart-domains-update` waehrend der zweistufigen Datenbank-
Veroeffentlichung. Der entscheidende Unterschied ist die Behandlung von
SIGINT/SIGTERM/SIGHUP gegenueber einem uncatchable SIGKILL.

## SIGTERM waehrend des Publish

Das Shell-Original installiert seinen EXIT/INT/TERM/HUP-Cleanup erst nach dem
Anlegen des temporaeren Arbeitsverzeichnisses und vor dem Schreiben des
RUNNING-States. Der Cleanup beendet sich mit Exitstatus 143. Ist
`STATE_RUNNING=1`, schreibt er den festen FAILED-Text
`update aborted (rc=143, e.g. service restart or error)`, aktualisiert den
State, ruft dabei **nicht** `logger` auf, entfernt das Arbeitsverzeichnis und
fuehrt keinen `restore_previous_database()`-Aufruf aus.

Go richtet die Signalbehandlung jetzt an derselben Grenze ein: Das
Arbeitsverzeichnis wird vor dem RUNNING-State angelegt; danach werden
SIGINT/SIGTERM/SIGHUP ueber einen Context erfasst. Der Updater liefert denselben
Exitstatus 143 und denselben FAILED-State. Im Publish-Pfad werden die
Context-Abbruchpunkte zwischen den Shell-Applet-Aufrufen geprueft. Ein Signal
nach dem ersten Rename stoppt damit vor dem zweiten Rename, ohne den im
Original ebenfalls ausbleibenden Rollback zu erfinden. Der Cleanup entfernt
TMPDIR. Ein Abbruch nach erfolgreichem `write_state OK` behaelt dagegen den
bereits geschriebenen OK-State, entfernt TMPDIR und beendet trotzdem mit 143.

## SIGKILL und nachfolgender Start

SIGKILL kann in beiden Implementierungen keine Trap oder Go-Defer-Funktion
laufen lassen. Der neue E2E-Test pausiert exakt nach dem ersten Rename:

- `domains` enthaelt bereits die neue Datenbank.
- `groups` enthaelt weiterhin die alte Datei.
- Der State bleibt `RUNNING`.
- `previous-domains`, `previous-groups` und `groups.new` verbleiben im
  temporaeren Arbeitsverzeichnis.
- Das Kernel-Flock wird mit dem Prozessende freigegeben; der persistente
  Lock-PID-Marker bleibt bestehen.

Der folgende Start entspricht dem Original: Es gibt **keinen** Startup-Scan,
kein automatisches Rollback und keine Wiederherstellung aus dem verwaisten
Arbeitsverzeichnis. Der neue Lauf validiert den alten Lock-PID-Marker, startet
eine frische Update-Transaktion und publiziert bei Erfolg ein neues, konsistentes
Dateipaar. Das alte Crash-Arbeitsverzeichnis bleibt unangetastet. Go fuehrt
absichtlich keine zusaetzliche Recovery-Logik ein, die das Original nicht hat.

## Neue End-to-End-Tests

- `TestDomainUpdaterInterruptedBetweenPublishesMatchesShell`: SIGTERM und
  SIGKILL nach dem ersten Rename; vergleicht Exitstatus, stdout/stderr,
  FAILED-/RUNNING-State, beide Live-Dateien, Workspace-Cleanup bzw. Crash-
  Artefakte und den anschliessenden erfolgreichen Neustart.
- `TestDomainUpdaterTerminationAfterSuccessStateMatchesShell`: SIGTERM waehrend
  des Logger-Aufrufs nach erfolgreichem `write_state OK`; prueft Exitstatus 143,
  Erhalt des OK-States, Logger-Aufruf und Workspace-Cleanup.

Beide Tests fuehren das unveraenderte Shell-Original und das Go-Binary in
getrennten chroot-Rootfs aus. Die Signaltests wurden jeweils auch einzeln mit
Race Detector ausgefuehrt.

## Verifikation Go210

Bestanden:

- Shell-vs.-Go-E2E fuer erfolgreichen Update-Lauf, Backup-Fehler, ersten und
  zweiten Rename-Fehler, SIGTERM zwischen den Renames, SIGKILL zwischen den
  Renames samt erneutem Start sowie SIGTERM nach erfolgreichem OK-State.
- Publish-/Rollback-Unit-Tests und Domain-Update-Loop-/Downloader-Signaltests.
- Gezielter Race-Lauf fuer die beiden neuen Signal-E2E-Tests.
- `go test ./cmd/trafficchartd`, Testkompilierung aller Pakete
  (`go test ./... -run '^$'`), `go vet ./...`, `go build ./...`.
- Statische Linux-Cross-Builds: amd64, arm64, armv7 und MIPSLE-softfloat.
- `make verify-layout`, POSIX-`sh -n`, BusyBox-`ash -n` und `make install` in
  einen frischen Staging-Root; beide Symlinks und der Init-Einstieg wurden
  anhand ihrer Staging-Ziele kontrolliert.

Nicht vollstaendig nachgewiesen:

- Ein breiter kombinierter Domain-Updater-/Race-Testlauf ueberschritt das
  aeussere Zeitlimit. Beide neuen Signal-E2E-Tests hatten zuvor jeweils einen
  gezielten Race-Lauf bestanden. Bei einer spaeteren Wiederholung nach
  zusaetzlichen Assertions lief der laengere SIGKILL-Race-Test erneut ins
  Zeitlimit; der Race-Test fuer SIGTERM nach OK-State bestand erneut. Die
  normalen Signal-E2E-Tests bestanden nach den zusaetzlichen Assertions.
- `go test ./...` mit Ausfuehrung aller Tests ist nicht vollstaendig beendet.
- Reale OpenWrt-Router, installierte Applet-Versionen, Netzwerk-/TLS-/Redirect-
  Verhalten und NSS-Hardware wurden nicht abgenommen.

Go210 ist ein weiterer verifizierter Zwischenstand, keine abgeschlossene
funktionale 1:1-Abnahme.
