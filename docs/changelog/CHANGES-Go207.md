# Go207 – Domain-Updater: SHA-256-Text, Umask und Backup-/Rollback-Metadaten

Go207 setzt auf Go206 auf und schliesst weitere Abweichungen im
Pruefsummen- und Publish-Teil des Domain-Updaters gegen das unveraenderte
`trafficchart-domains-update`.

## SHA-256-Pruefung folgt der Original-CLI

Die Go-Implementierung verwendet an dieser Stelle nicht mehr `crypto/sha256`
als Ersatz fuer den Shell-Aufruf. Sie verlangt wie das Original `sha256sum` im
PATH und fuehrt die originale Pipeline

```sh
sha256sum "$YML" | awk '{print $1}'
```

aus. Der von `awk` ausgegebene erste Feldtext wird mit dem durch die bereits
BusyBox-differential getestete `sed`-Semantik extrahierten ersten Feld der
Release-Pruefsummendatei als Text verglichen. Dadurch bleiben die folgenden
Unterschiede erhalten:

- Ein fehlendes `sha256sum` erzeugt `sha256sum is required for a safe update`
  und den originalen FAILED-State statt eines erfolgreichen nativen Go-Hashes.
- Grossbuchstaben im Hextext werden abgelehnt: `sha256sum` liefert den Digest
  in Kleinbuchstaben und das Original vergleicht Zeichen fuer Zeichen.
- Leere, ungueltige und nicht passende Pruefsummen fuehren zur einheitlichen
  Originalmeldung `v2fly checksum verification failed`.
- Der Shell-Pipelinevertrag bleibt erhalten: Der Exitstatus des ersten
  `sha256sum`-Kommandos wird durch den Status von `awk` maskiert; stdout wird
  durch Command-Substitution verarbeitet, die nur abschliessende LF entfernt.

End-to-End-Nachweise:

- `TestDomainUpdaterSHA256SumSemanticsMatchShippedShell/uppercase_checksum_is_rejected_textually`
- `TestDomainUpdaterSHA256SumSemanticsMatchShippedShell/missing_sha256sum_is_fatal`
- `TestFirstDomainChecksumFieldMatchesShippedBusyBoxSed`
- `TestDomainUpdaterFullRunMatchesShippedShell`

## Publish-Modi und Backup-/Rollback-Metadaten

Das Original setzt die beiden fertig kompilierten Dateien explizit mit
`chmod 0644`, unabhaengig von der geerbten Prozess-Umask. Go chmodt jetzt beide
Staging-Dateien ebenfalls explizit. Ein kompletter chroot-E2E-Test fuehrt beide
Updater mit `umask 077` aus und vergleicht die publizierten Bytes und Modi.

Fuer die vorherige Datenbank und die Rollback-Wiederherstellung verwendet das
Shell-Original `cp -p`. `copyFile()` bewahrt jetzt die dazugehoerigen
Dateimetadaten: Besitzer/Gruppe, Modus und Zeitstempel im beobachteten
BusyBox-`cp -p`-Format. Die BusyBox-Version dieser Entwicklungsumgebung
speichert Zeitstempel mit Sekundengenauigkeit und setzt die Ziel-atime auf die
mtime; genau dieses Verhalten wird im Differentialtest verglichen.

- `TestCopyFilePreservesBusyBoxCPPMetadata` vergleicht Go mit `busybox cp -p`
  fuer Inhalt, Modus, Besitzer/Gruppe, atime und mtime.
- `TestDomainDatabasePublishRollbackRestoresOriginalMetadata` injiziert einen
  Fehler beim zweiten Rename und prueft, dass beide alten Dateien mit ihren
  urspruenglichen Inhalten, Modi und mtime wiederhergestellt werden.
- `TestDomainUpdaterSHA256SumSemanticsMatchShippedShell/publish_modes_ignore_inherited_restrictive_umask`
  prueft den vollstaendigen Publish bei `umask 077` gegen das Original.

Die Rename-Funktion ist fuer den deterministischen Rollback-Test injizierbar;
Produktiv wird unveraendert `os.Rename` verwendet.

## Verifikation Go207

Bestanden:

- Vollstaendige fokussierte Domain-Updater-/Downloader-/Parser-Testgruppe:
  `go test ./internal/traffic -run 'Test(Domain|AWKDomain|CompileDomain)'`.
- Gezielter Race-Lauf der neuen SHA-256-, Copy-Metadaten- und Publish-/Rollback-
  Tests.
- Vollstaendiger erfolgreicher Updater-E2E sowie die drei neuen chroot-E2E-
  Faelle (uppercase checksum, fehlendes `sha256sum`, restriktive Umask).
- BusyBox-`cp -p`-Metadatenvergleich und injizierter zweiter-Rename-Rollback.
- `go test ./cmd/trafficchartd` und `go test ./... -run '^$'`.
- `go vet ./...` und `go build ./...`.
- Statische Linux-Cross-Builds: amd64, arm64, armv7 und MIPSLE-softfloat.
- `make verify-layout`, POSIX-`sh -n` und BusyBox-`ash -n` des Init-Skripts.
- `make install` in einen frischen Staging-Root; beide Symlinks
  (`trafficchart-domains-update` und `rpcd/luci.trafficchart`) zeigen auf das
  statisch gebaute `trafficchartd`.

Nicht vollstaendig nachgewiesen:

- Der breite Race-Lauf der gesamten Domain-Updater-Testgruppe ueberschritt das
  aeussere Zeitlimit. Die gezielten Race-Tests der neuen Aenderungen bestanden.
- `go test ./...` wurde nicht vollstaendig ausgefuehrt.
- Die konkrete OpenWrt-Version von `sha256sum`, `awk` und `cp` sowie reale
  Router-/NSS-Hardware wurden nicht auf einem Router abgenommen. Der
  Metadatenvergleich verwendet das BusyBox-Applet der Entwicklungsumgebung.
- Reale Netzwerk-/TLS-/Redirecttests und Hardwareabnahme stehen aus.

Go207 ist ein weiterer verifizierter Zwischenstand, keine abgeschlossene
funktionale 1:1-Abnahme.
