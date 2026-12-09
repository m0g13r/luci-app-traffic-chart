# Go208 – Domain-Updater: Publish-Reihenfolge und vollstaendige Rollback-Fehlerpfade

Go208 setzt auf Go207 auf und gleicht die Transaktion fuer die beiden
Domain-Datenbankdateien weiter an den unveraenderten
`trafficchart-domains-update`-Block an. Der Schwerpunkt liegt auf der exakten
Reihenfolge der Operationen, den festen FAILED-Meldungen und den Nebenwirkungen
bei fehlgeschlagenen Backups und Renames.

## Reihenfolge von Staging, Backup und Publish

Die Go-Implementierung bildet jetzt die Shell-Reihenfolge nach:

1. `domains.new` und `groups.new` werden vollstaendig erzeugt.
2. `domains.new` wird vor dem Backup explizit auf `0644` gesetzt.
3. Beide vorhandenen Ziele werden mit `cp -p` gesichert.
4. `domains.new` wird nach `domains` verschoben.
5. Erst danach wird `groups.new` auf `0644` gesetzt.
6. `groups.new` wird nach `groups` verschoben.

Damit bleibt auch ein Fehler beim zweiten chmod ein Fehler *nach* dem ersten
Publish und loest denselben Rollback wie im Original aus. Die vier Shell-
Operationen `cp -p`, `chmod 0644`, `mv -f` und `rm -f` werden ueber `/bin/sh`
und die tatsaechlich installierten System-Applets ausgefuehrt. Dadurch bleiben
auch BusyBox-Diagnosen, PATH-Verhalten und das `mv`-Verhalten ueber
Dateisystemgrenzen erhalten, statt diese Aufrufe mit `io.Copy`, `os.Chmod`,
`os.Rename` oder `os.Remove` nur naeherungsweise nachzubilden.

## Fehlerpfade und feste FAILED-Meldungen

- Fehler beim Sichern der Domain-Regeln: `cannot back up existing domain rules before publish`.
- Fehler beim Sichern der Kategoriegruppen: `cannot back up existing category groups before publish`.
- Auch ein Fehler des *ersten* `mv` ruft jetzt `restore_previous_database()` auf.
- Fehler beim chmod der Gruppen-Datei oder beim zweiten `mv` stellen beide
  Dateien wieder her und melden `category-group publish failed; previous database restored`.
- Schlaegt die Wiederherstellung selbst fehl, wird die jeweilige originale
  `rollback was incomplete; verify domain database files`-Meldung verwendet.
- War eines der Ziele vor der Transaktion nicht vorhanden, entfernt der
  Rollback eine waehrend des fehlgeschlagenen Publish neu angelegte Datei mit
  `rm -f`, statt sie zurueckzulassen.
- Der Rollback versucht weiterhin beide Ziele wiederherzustellen, auch wenn
  bereits die Wiederherstellung des ersten Ziels fehlschlaegt.

## Shell-semantische Behandlung von `old_count`

Ein zusaetzlicher End-to-End-Fall verwendet ein Verzeichnis anstelle der
bisherigen `domains`-Datei. Das Original bildet `old_count` durch
`[ -r ]` und `wc -l < file 2>/dev/null || echo 0`. BusyBox `wc` kann bei einem
Verzeichnis bereits `0` ausgeben und danach fehlschlagen; `|| echo 0` erzeugt
somit einen mehrzeiligen Wert. Go bewahrt jetzt diesen rohen Text nach
Command-Substitution, schreibt ihn in `RUNNING`-/`FAILED`-State und ueberlaesst
`[ "$old_count" -eq "$count" ]` der Plattform-Shell. Damit stimmt auch die
BusyBox-ash-Diagnose `bad number` im Fehlerlauf ueberein.

## Differential- und Regressionstests

- `TestDomainUpdaterBackupFailuresMatchShippedShell` vergleicht beide
  Backup-Fehlerfaelle im privaten chroot einschliesslich Exitstatus, FAILED-
  State, BusyBox-`cp`-stderr und der Ash-Diagnose des Verzeichnisfalls.
- `TestDomainDatabasePublishFirstRenameFailureRollsBackExistingPair` prueft
  das Rollback nach einem Fehler beim ersten Rename samt Inhalt, Modus und mtime.
- `TestDomainDatabasePublishGroupsChmodFailureRollsBackFirstRename` beweist,
  dass das Gruppen-chmod erst nach dem ersten Rename stattfindet und danach
  beide alten Dateien wiederhergestellt werden.
- `TestDomainDatabasePublishRollbackRemovesPreviouslyAbsentOutput` prueft den
  Mischfall, in dem nur eine alte Datenbankdatei vorhanden war.
- `TestDomainDatabasePublishRollbackFailureUsesOriginalIncompleteMessage`
  injiziert einen Fehler bei der ersten Wiederherstellung und prueft, dass
  trotzdem auch das zweite Ziel wiederhergestellt wird.
- `TestDomainDatabasePublishBackupFailuresUseOriginalMessages` deckt beide
  festen Backup-Fehlermeldungen ab.
- Die Go207-Nachweise zu `sha256sum`, `umask 077`, `cp -p`-Metadaten und dem
  zweiten-Rename-Rollback bleiben bestehen.

## Verifikation Go208

Bestanden:

- Fokussierter Updater-/Publish-End-to-End-Block:
  `go test ./internal/traffic -run '^(TestDomainUpdater|TestDomainDatabasePublish|TestDomainUpdateDownloads|TestDomainUpdateKeeps|TestDomainUpdateUsesJsonfilter)'`.
- Die neue Backup-E2E-Gruppe im normalen und gezielten Race-Lauf.
- Transaktions-Unit-Tests fuer ersten Rename, Gruppen-chmod, zweiten Rename,
  fehlende alte Dateien, Backupfehler und unvollstaendigen Rollback.
- Gezielter Race-Lauf der neuen Transaktions-Tests.
- `go test ./cmd/trafficchartd` und Testkompilierung aller Pakete
  (`go test ./... -run '^$'`).
- `go vet ./...` und `go build ./...`.
- Statische Linux-Cross-Builds: amd64, arm64, armv7 und MIPSLE-softfloat.
- `make verify-layout`, POSIX-`sh -n` und BusyBox-`ash -n` des Init-Skripts.
- `make install` in einen frischen Staging-Root; beide RPC-/Updater-Symlinks
  zeigen auf `trafficchartd`.

Nicht vollstaendig nachgewiesen:

- Ein noch breiterer kombinierter Domain-/Parser-Testfilter ueberschritt in
  diesem Lauf das aeussere Zeitlimit. Der oben genannte fokussierte Updater-/
  Publish-Block und die gezielten Race-Tests bestanden separat.
- Der breite Race-Lauf und `go test ./...` mit Ausfuehrung aller Tests wurden
  nicht vollstaendig abgeschlossen.
- Reale OpenWrt-Router, installierte Applet-Versionen und NSS-Hardware wurden
  nicht getestet.

Go208 ist ein weiterer verifizierter Zwischenstand, keine abgeschlossene
funktionale 1:1-Abnahme.
