# Go209 – Domain-Updater: Fortschrittsausgabe und vollstaendige Publish-E2E-Paritaet

Go209 setzt auf Go208 auf und schliesst weitere beobachtbare Unterschiede im
Domain-Updater gegen das unveraenderte `trafficchart-domains-update`.

## Fortschrittsprotokoll der Parser-Pipeline

Der Shell-Updater meldet nach erfolgreichem Download und erfolgreicher
Pruefsummenpruefung den Beginn der Parser-Pipeline, anschliessend die
abgeschlossenen Parser-Stufen 1 und 2 sowie das Ende der Verarbeitung. Go hatte
bisher nur den Beginn des Downloads ausgegeben.

Go schreibt jetzt die entsprechenden Meldungen in derselben Reihenfolge und
mit denselben Zeitformaten. `domainUpdaterAWKBinary()` verwendet die gleiche
Werkzeugauswahl wie `AWKBIN=$(command -v gawk || echo awk)`. Der Parser liefert
zusaetzlich die Anzahl der von `p1.awk` physisch ausgegebenen Zeilen vor der
spaeteren `grep`-/`sort`-Filterung. Der Zaehler umfasst deshalb auch ungueltige
Schluessel, die erst in Stufe 2 herausgefiltert werden, genau wie `wc -l` auf
`s1.tsv`.

Der rohe `old_count`-Text wird auch in der Startmeldung ausgegeben. Das ist
relevant, wenn BusyBox-`wc` beim Lesen eines Verzeichnisses erst `0` schreibt,
dann mit Fehler endet und `|| echo 0` einen zweiten Wert anhaengt. Go darf
hierfuer nicht den separat geparsten Integer verwenden.

## Erfolgsabschluss

Nach erfolgreichem Publish schreibt das Original die Abschlussmeldung auf
stdout und sendet einen Eintrag mit `logger -t trafficchart`. Go hatte bisher
eine eigene Diagnose auf stderr geschrieben. Go gibt jetzt die originale
Erfolgsmeldung mit der rohen `previous_count`-Textdarstellung auf stdout aus
und fuehrt denselben Logger-Aufruf aus. Die zusaetzliche Go-spezifische
stderr-Meldung wurde entfernt.

## Differential-E2E fuer Transaktionsfehler

`TestDomainUpdaterPublishRenameFailuresMatchShippedShell` fuehrt das
unveraenderte Shell-Original und das Go-Binary in getrennten chroot-Rootfs aus.
Ein `mv`-Shim scheitert gezielt nur fuer `domains.new` oder `groups.new`; alle
anderen `mv`-Aufrufe, darunter State-Publikation, verwenden das echte BusyBox-
Applet. Verglichen werden Exitstatus, stdout (mit ausschliesslicher
Zeitstempel-Normalisierung), stderr, FAILED-State und beide zurueckgerollten
Dateien samt Inhalt, Modus und mtime. Auch die temporären Update-Verzeichnisse
muessen nach beiden Fehlerfaellen entfernt sein.

Die bereits bestehenden Backup-Verzeichnis-E2E-Faelle vergleichen jetzt
ebenfalls stdout zusaetzlich zu stderr und State. Damit wird insbesondere der
mehrzeilige `old_count`-Starttext bytegenau abgesichert.

## Verifikation Go209

Bestanden:

- Vollstaendige fokussierte Domain-Updater-/Downloader-/Parser-Testgruppe:
  `go test ./internal/traffic -run 'Test(Domain|AWKDomain|CompileDomain)' -count=1`.
- Erfolgs-E2E, Backup-Fehler-E2E und erster/zweiter Rename-Fehler-E2E gegen das
  unveraenderte Shell-Original, einschliesslich stdout/stderr und State.
- Gezielter Race-Lauf der Publish-/Rollback-E2E- und Unit-Tests.
- `go test ./cmd/trafficchartd` und Testkompilierung aller Pakete
  (`go test ./... -run '^$'`).
- `go vet ./...` und `go build ./...`.
- Statische Linux-Cross-Builds: amd64, arm64, armv7 und MIPSLE-softfloat.
- `make verify-layout`, POSIX-`sh -n` und BusyBox-`ash -n` des Init-Skripts.
- `make install` in einen frischen Staging-Root; Binary, Init-Skript und beide
  RPC-/Updater-Symlink-Einstiege wurden geprueft.

Nicht vollstaendig nachgewiesen:

- Der breite Race-Lauf ueber den gesamten Updater-/Publish-Testblock
  ueberschritt das aeussere Zeitlimit. Die gezielten Race-Tests bestanden.
- `go test ./...` mit Ausfuehrung aller Tests wurde nicht vollstaendig beendet.
- Reale OpenWrt-Router, installierte Applet-Versionen, Netzwerk-/TLS-/Redirect-
  Verhalten und NSS-Hardware wurden nicht abgenommen.

Go209 ist ein weiterer verifizierter Zwischenstand, keine abgeschlossene
funktionale 1:1-Abnahme.
