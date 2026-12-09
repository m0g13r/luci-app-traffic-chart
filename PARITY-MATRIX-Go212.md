## Go212 – Persistenz-Quell-FD gegen vorvalidierten Pfad abgleichen

`trafficchart-persist-exec::open_source_fd()` berechnet `SRC_CANON` vor dem
Oeffnen und kontrolliert danach `/proc/$$/fd/4` per `verify_fd`. Go212 bildet
diese Grenze nun mit `/proc/self/fd/N` plus `os.SameFile()` nach. Ein nach der
Pfadauflösung ersetztes oder geloeschtes Quellziel wird abgelehnt; ohne
`/proc/self/fd` wird fail-closed beendet.

Nachgewiesen: drei neue Regressionstests fuer Path-Swap, geloeschten Pfad
und fehlendes `/proc/self/fd`,
die unveraenderte BusyBox-Shell-Differentialmatrix, fokussierte Persistenztests
mit und ohne Race Detector, Kompilierung aller Pakete, Vet, Build, statische
Linux-Cross-Builds fuer amd64/arm64/armv7/MIPSLE-softfloat, OpenWrt-Layout und
Shellsyntax. `go test ./...` wurde durch ein aeusseres fuenfminuetiges
Limit nicht vollstaendig beendet. Vollstaendige Testsuite sowie reale
OpenWrt-/NSS-/PPE- und Mount-/Unmount-Hardwaretests bleiben offen.
Details: `CHANGES-Go212.md`.

---

## Go211 – RDNS-Resolver-Tool-Parität

Der produktive `trafficchart-rdns`-Go-Worker waehlt jetzt dieselben
Systemwerkzeuge wie das Shell-Original (`dig`, `drill`, `nslookup`) in derselben
Prioritaet, verwendet `timeout 3` nur bei vorhandener Utility und uebernimmt die
jeweiligen Argument- und AWK-Ausgabepfade. Auch leere `PATH`-Komponenten,
der Shell-Default bei nicht gesetztem `PATH`, Logger-Aufrufe und die
Signal-Trap-Grenze werden angeglichen. `RDNS_SERVER`-Fallback und die
Verarbeitung der ersten PTR-Antwort sind gegen die unveraenderte Shellfunktion
unter BusyBox differenziell getestet. Die
vollstaendige RDNS- und Systemparitaet ist weiterhin nicht hardwareabgenommen;
Details: `CHANGES-Go211.md` und `PARITY-MATRIX-Go211.md`.

---

## Go210 – Domain-Updater: Signal-Abbruch und Crash-Wiederanlauf

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| Signal-Trap-Grenze | Workspace wird vor RUNNING angelegt; SIGINT/SIGTERM/SIGHUP werden danach behandelt | `TestDomainUpdaterInterruptedBetweenPublishesMatchesShell` |
| SIGTERM zwischen Renames | Exit 143; FAILED-Text wie EXIT-Trap; kein `logger`; kein Rollback; TMPDIR wird entfernt; erste neue Datei bleibt live | `TestDomainUpdaterInterruptedBetweenPublishesMatchesShell/SIGTERM_runs_shell_cleanup_trap` |
| SIGKILL zwischen Renames | Keine Trap/Defer-Cleanup; RUNNING bleibt; neue `domains` plus alte `groups`; Backups und `groups.new` bleiben erhalten | `TestDomainUpdaterInterruptedBetweenPublishesMatchesShell/SIGKILL_leaves_partial_publish_and_workspace` |
| Neustart nach SIGKILL | Kein Startup-Scan und kein Rollback; frischer Update-Lauf publiziert ein neues Paar und laesst das verwaiste Arbeitsverzeichnis liegen | dasselbe E2E, Restart-Abschnitt |
| SIGTERM nach OK-State | Exit 143, aber erfolgreicher State bleibt OK; Logger wurde bereits ausgefuehrt; TMPDIR wird entfernt | `TestDomainUpdaterTerminationAfterSuccessStateMatchesShell` |
| Publish-Abbruchpunkte | Context-Abbruch wird zwischen `chmod`/`mv`-Applets erkannt; Signal-Abbruch wird nicht als normaler Rename-Fehler behandelt | `publishDomainPairWithContext`, beide Signal-E2E-Tests |

Verifiziert: erfolgreiche Update-E2E, Backup-/Rename-Fehler-E2E, SIGTERM-/SIGKILL-
E2E und Neustart nach SIGKILL, fruehere gezielte Race-Laeufe fuer beide
Signaltests, Publish-/Rollback-Unit-Tests, Downloader-Signaltest,
Domain-Update-Loop, Daemon-Tests, Testkompilierung, Vet, Build, vier
Cross-Builds, OpenWrt-Layout, Shellsyntax und Install-Staging. Ein spaeterer
Race-Wiederholungslauf des laengeren SIGKILL-E2E ueberschritt das Zeitlimit;
der SIGTERM-nach-OK-Race-Test bestand erneut. Breiter kombinierter Testlauf
und volle `go test ./...`-Ausfuehrung blieben wegen Zeitlimit offen;
Router-/NSS-Hardware ist nicht abgenommen. Details: `CHANGES-Go210.md`.

---

## Go209 – Domain-Updater: sichtbare Ausgabe und Publish-Fehler-E2E

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| Downloader-/Parser-Fortschritt | Meldungen fuer Download/Checksumme, Parser-Stufe 1, Stufe 2 und Ende der Verarbeitung mit originaler Reihenfolge und AWK-Binary-Auswahl | `TestDomainUpdaterFullRunMatchesShippedShell`, `TestDomainUpdaterPublishRenameFailuresMatchShippedShell` |
| Stufe-1-Zaehler | Anzahl physischer `p1.awk`-Ausgabezeilen vor grep/sort; ungueltige spaeter gefilterte Schluessel werden mitgezaehlt | `compileDomainListWithStats`, Shell-vs.-Go-E2E |
| Mehrzeiliges `old_count` | Roher `wc -l || echo 0`-Text bleibt auch in der Startmeldung erhalten; kein Rueckfall auf den ersten Integer | `TestDomainUpdaterBackupFailuresMatchShippedShell` |
| Erfolgsabschluss | Originale Abschlussmeldung auf stdout und `logger -t trafficchart`; keine Go-spezifische stderr-Diagnose | `TestDomainUpdaterFullRunMatchesShippedShell` |
| Erster Rename fehlgeschlagen | Originaler Rollback beider Ziele, unveraenderte FAILED-Meldung und identische Ausgaben | `TestDomainUpdaterPublishRenameFailuresMatchShippedShell/first_domains_rename_fails_and_both_backups_are_restored` |
| Zweiter Rename fehlgeschlagen | Bereits publizierte Domain-Datei und Gruppen-Ziel werden beide aus `cp -p`-Backups wiederhergestellt | `TestDomainUpdaterPublishRenameFailuresMatchShippedShell/second_groups_rename_fails_after_domains_publish_and_pair_is_restored` |
| Backup-Verzeichnisfehler | stdout einschliesslich mehrzeiligem `old_count`, BusyBox-stderr, FAILED-State und Exitstatus | `TestDomainUpdaterBackupFailuresMatchShippedShell` |

Verifiziert: `go test ./internal/traffic -run 'Test(Domain|AWKDomain|CompileDomain)'`,
Erfolgs-/Backup-/Rename-End-to-End-Differentialtests, gezielter Race-Lauf der
Transaktionsfaelle, Daemon-Tests, Testkompilierung aller Pakete, Vet, Build,
amd64/arm64/armv7/MIPSLE-Cross-Builds, OpenWrt-Layout, Shellsyntax und frisches
Install-Staging. Breiter Race-Lauf, vollstaendige `go test ./...`-Ausfuehrung
und reale Router-/NSS-Hardwareabnahme bleiben offen. Details: `CHANGES-Go209.md`.

---

## Go208 – Publish-Transaktion und Rollback-Fehlerpfade

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| Staging-Reihenfolge | beide Dateien erzeugen; `domains.new` chmod vor Backup, `groups.new` erst nach erstem Rename | `TestDomainDatabasePublishGroupsChmodFailureRollsBackFirstRename` |
| Backup | `cp -p` fuer beide Ziele; feste FAILED-Meldungen und BusyBox-stderr | `TestDomainUpdaterBackupFailuresMatchShippedShell`, `TestDomainDatabasePublishBackupFailuresUseOriginalMessages` |
| Erster Rename | Fehler loest wie im Original trotzdem `restore_previous_database()` aus | `TestDomainDatabasePublishFirstRenameFailureRollsBackExistingPair` |
| Gruppen-chmod / zweiter Rename | nach erstem Publish; Rollback stellt beide alten Dateien wieder her | `TestDomainDatabasePublishGroupsChmodFailureRollsBackFirstRename`, `TestDomainDatabasePublishRollbackRestoresOriginalMetadata` |
| Fehlende alte Datei | Rollback entfernt eine neu publizierte Datei, wenn das Ziel vorher nicht existierte | `TestDomainDatabasePublishRollbackRemovesPreviouslyAbsentOutput` |
| Unvollstaendiger Rollback | Fehler des ersten Restore-Schritts verhindert den Restore des zweiten Ziels nicht; feste Originalmeldung | `TestDomainDatabasePublishRollbackFailureUsesOriginalIncompleteMessage` |
| `old_count` | `[ -r ]`, `wc -l || echo 0`, roher Command-Substitution-Text und Shell-`test -eq`-Diagnose bleiben erhalten | `TestDomainUpdaterBackupFailuresMatchShippedShell` |
| System-Applets | `cp -p`, `chmod`, `mv -f`, `rm -f` ueber `/bin/sh`, inklusive Applet-Diagnosen | Backup-E2E und Publish-Fehler-Unit-Tests |

Verifiziert: fokussierter Updater-/Publish-End-to-End-Block, gezielter Race-Lauf
der neuen Transaktionsfaelle, Daemon-Tests, Testkompilierung aller Pakete,
`go vet ./...`, `go build ./...`, vier statische Cross-Builds, OpenWrt-Layout,
Shellsyntax und Install-Staging. Ein breiterer kombinierter Domain-/Parser-
Testfilter ueberschritt das Zeitlimit; volle `go test ./...`, breiter Race-Lauf
und Router-/NSS-Hardwareabnahme bleiben offen. Details: `CHANGES-Go208.md`.

---

## Go207 – SHA-256- und Datenbank-Publish-Transaktion

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| `sha256sum`-Verfuegbarkeit | Originaler Pflichtcheck; fehlt das Applet, FAILED mit `sha256sum is required for a safe update` | `TestDomainUpdaterSHA256SumSemanticsMatchShippedShell/missing_sha256sum_is_fatal` |
| Digest-Ausgabe | Originalpipeline `sha256sum "$YML" | awk '{print $1}'`; Vergleich als exakter Kleinbuchstaben-Text statt case-insensitivem Hex-Decoding | `TestDomainUpdaterSHA256SumSemanticsMatchShippedShell/uppercase_checksum_is_rejected_textually` |
| Checksum-Feld | erste physische Zeile, POSIX-Whitespace-Trennung und Shell-Command-Substitution wie BusyBox-sed | `TestFirstDomainChecksumFieldMatchesShippedBusyBoxSed` |
| Publish-Modi | beide finalen Dateien explizit `0644`, unabhaengig von `umask 077` | `TestDomainUpdaterSHA256SumSemanticsMatchShippedShell/publish_modes_ignore_inherited_restrictive_umask` |
| `cp -p` Backups | Inhalt, Modus, Besitzer/Gruppe und BusyBox-Zeitstempelverhalten fuer Backup/Restore | `TestCopyFilePreservesBusyBoxCPPMetadata` |
| Zweiter Rename schlaegt fehl | erster Publish wird zurueckgerollt; beide alten Dateien kommen mit Inhalt, Modus und mtime zurueck | `TestDomainDatabasePublishRollbackRestoresOriginalMetadata` |

Verifiziert: vollstaendige fokussierte Domain-Updater-/Downloader-/Parser-
Testgruppe, gezielte Race-Tests fuer die neuen Pruefsummen-/Publish-Pfade,
Updater-chroot-E2E, BusyBox-`cp -p`-Metadatenvergleich, Daemon-Tests,
Testkompilierung aller Pakete, Vet, Build, Cross-Builds
amd64/arm64/armv7/MIPSLE-softfloat, OpenWrt-Layout, POSIX-/BusyBox-Shellsyntax
und Install-Staging. Der breite Race-Lauf der gesamten Domain-Updater-Gruppe
ueberschritt das aeussere Zeitlimit; `go test ./...` wurde nicht vollstaendig
ausgefuehrt. Live-Router- und Hardwaretests stehen aus. Details: `CHANGES-Go207.md`.

---

## Go206 – Domain-Updater: Retry-Fehlerpfad und jsonfilter

| Bereich | Paritätsverhalten | Testnachweis |
|---|---|---|
| `FETCH_TRIES=0` | Downloader-Schleifen bleiben leer; unset-`rc`-Diagnose wird ausgegeben, Funktion läuft im `||`-Kontext weiter, `fetch.detail` und FAILED-State werden geschrieben, Exitstatus 1 | `TestDomainFetcherInvalidRetryCountMatchesBusyBoxAshOrList`, `TestDomainUpdaterInvalidFetchTriesAbortMatchesShippedShell` |
| Ungültige Retry-Zahlen | BusyBox-ash-`test -lt`-Semantik für Vorzeichen, gemischten ASCII-Leerraum, Dezimal-/Textwerte und Überlauf; kein Downloader-Aufruf bei ungültigem Operanden | dieselben Tests |
| Kein Werkzeug + ungültige Retry-Zahl | Spezifischer no-downloader-Hinweis hat Vorrang; weder `rc`-Diagnose noch Retry-Fehler wird ohne verfuegbares Tool erzeugt | `TestDomainDownloaderInvalidRetryCountWithoutToolsMatchesShippedShell` (Metadaten und Assets) |
| Asset-ID-Auslese | Originale `jsonfilter -i FILE -e EXPR`-Argumente und beide festen JSONPath-Ausdrücke; stderr verworfen, Exitstatus ignoriert, nur abschliessende LF entfernt | `TestDomainJSONFilterCommandSubstitutionMatchesShell` |
| ID-Validierung | Newline-getrennte Mehrfachtreffer bleiben Mehrfachwerte und scheitern an der Dezimalprüfung; IDs werden als Text ohne `Atoi`-Normalisierung weitergegeben | `TestDomainUpdateUsesJsonfilterIDsWithoutNumericNormalization`, `TestDomainUpdateRejectsMultipleJsonfilterMatchesLikeShell` |
| Fehlendes `jsonfilter` | Vor Metadaten-Download erkannt; originaler FAILED-State und Fehlertext | `TestDomainUpdateRequiresJsonfilterBeforeMetadataDownload` |
| Gesamtablauf | Vollständiger erfolgreicher Download-/Prüfsummen-/Parser-/Publish-Lauf bleibt mit dem unveränderten Shell-Updater differential geprüft | `TestDomainUpdaterFullRunMatchesShippedShell` |

Verifiziert: vollständige fokussierte Domain-Updater-/Downloader-/Parser-Gruppe
mit und ohne Race Detector, beide Updater-chroot-E2E-Fälle separat,
`go test ./cmd/trafficchartd`, Testkompilierung aller Pakete, `go vet ./...`,
`go build ./...`, Cross-Builds amd64/arm64/armv7/MIPSLE-softfloat,
`make verify-layout`, POSIX-/BusyBox-Shellsyntax sowie `make install`-Staging
mit den beiden Symlink-Einstiegen. Die vollständige `go test ./...`-Suite und
der breite RPC-Testlauf wurden nicht abgeschlossen. Live-OpenWrt-Utility-/Netzwerk-
und Hardwaretests stehen aus. Details: `CHANGES-Go206.md`.

---

## Go205 – Domain-Updater-Downloader-Fallbacks

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| Release-Metadaten | Auswahl `uclient-fetch` → `wget` → `curl`; Originalargumente fuer alle drei Tools | `TestDomainDownloaderFallbackAndRetryOrder`, `TestDomainDownloaderOrderAndArgumentsMatchShippedShell` |
| Release-Assets | Auswahl `uclient-fetch` → `curl`; wget wird nicht aufgerufen; `Accept: application/octet-stream` in beiden Originalformen | `TestDomainDownloaderAssetSkipsWgetAndUsesAcceptHeader` |
| Wiederholungen | `FETCH_TRIES` (unset/leer = 3), Zahlen-/Whitespace-Validierung samt ash-Diagnose bei ungültigen Werten, `sleep 2` nach jedem fehlgeschlagenen Versuch einschliesslich des letzten Versuchs je Tool | `TestDomainFetchAttemptsMatchesBusyBoxShell`, `TestDomainFetcherInvalidRetryCountMatchesBusyBoxAshOrList`, Fallback-Trace-E2E |
| Laufzeit-/Groessenlimit | `ulimit -f 131072`, optional `timeout 100`, Post-Download-Grenze 64 MiB | `TestDomainDownloaderFileLimitMatchesShippedShell`, `TestDomainDownloaderSignalExitCodeMatchesShippedShell` |
| Fehlerdiagnose | `fetch.one`, letzte zwei nicht-leere stderr-Zeilen, CR/LF-Normalisierung, `wc -c` inklusive Read-Error-Ausgabe, NUL-/`cut -c`-Quirk, 160-Byte- und 400-Zeichen-Grenzen, ASCII-C-Locale-TLS-Suche und Metadaten-TLS-Hinweis nur auf Metadatenpfad | `TestDomainDownloaderFailureDiagnosticsMatchShippedShell`, `TestDomainAssetDownloaderFailureDiagnosticsMatchShippedShell`, `TestDomainFetchNoteMatchesBusyBoxShell`, `TestDomainFetchTLSHintUsesPOSIXCLOCALECaseFolding` |
| Kein Werkzeug vorhanden | Getrennte Originalmeldungen fuer Metadaten und Asset-API | `TestDomainDownloaderNoToolProducesOriginalDiagnostic`, `TestDomainAssetDownloaderMissingDiagnosticMatchesShippedShell` |
| Vollstaendiger Update-Erfolg | Shell-vs.-Go-Vergleich mit den Originalpfaden, Cache-/State-Dateien und heruntergeladenen Fixtures | `TestDomainUpdaterFullRunMatchesShippedShell` |
| Produktive Konfiguration | Fest verdrahtete Originalpfade/API/Regelschwelle; keine Go-only `TC_DOMAIN_*`-Overrides | `defaultDomainUpdateOptions`, Updater-E2E und Konfigurationstests |

Verifiziert: fokussierter Domain-Updater-/Downloader-/Parser-Block, gezielter
Downloader-Race-Lauf, RPC-End-to-End-Regressionen sowie separate History-/
Persistence-Regressionen,
`go vet ./...`, `go test ./... -run '^$'`, `go build ./...`, Cross-Builds
amd64/arm64/armv7/MIPSLE-softfloat, `make verify-layout`, POSIX-`sh -n`,
BusyBox-`ash -n`, `make install` und chroot-Symlink-Dispatch. Die vollstaendige
Projekttestsuite und der breite Race-Lauf sind nicht abgeschlossen.

Offen: Live-Netzwerk-/TLS-/Redirecttests mit den konkret installierten
OpenWrt-Werkzeugversionen sowie Router-/NSS-Hardwareabnahme stehen aus. Details:
`CHANGES-Go205.md`.

---

## Go204 – Domain-Updater-Parser und Retry-Steuerung

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| `p1.awk` | ASCII-lowercased physische Zeilen, exakte Top-Level-/`length:`-/Regel-Praefixe; App-Zustand bleibt bei nicht erkannten verschachtelten Namen erhalten | `TestCompileDomainListMatchesShippedAWKReference`, Fixtures 10/14 |
| `re.awk` | eigenstaendige Originaltext-Namens-/Regex-Zustandsmaschine; AWK-kompatibles Unquoting | derselbe BusyBox-AWK-Differentialtest, Fixtures 9/10/14 |
| Gruppen-AWK | eigener Namensparser ohne YAML-Escape-Decoding | BusyBox-AWK-Differentialtest, Fixtures 10/11/16 |
| Recordgrenzen | nur LF wird entfernt; CR bleibt physischer AWK-Record-Inhalt | Fixture 11 (CRLF) |
| `length:`-Numerik | BusyBox-numerischer Praefixparser einschliesslich Hex, Exponent, `Inf`/`NaN`, danach signed-32-bit-`%06d`; lexikografischer Tie-Break wie `sort -u` | `TestAWKDomainLengthMatchesShippedBusyBoxAwk`, Fixture 15 |
| App-Namen | `p1.awk` entfernt End-Whitespace nur zusammen mit einer schliessenden Quote; Gruppen-/Regex-Pipelines behalten ihre eigenen Trim-Regeln | Fixture 16 |
| Retry-Konfiguration | unset/leer `FETCH_TRIES` = 3; numerische Werte werden uebernommen | `TestDomainFetchAttemptsMatchesBusyBoxShell` |
| Download-Timeout | feste 100-Sekunden-Grenze wie `timeout 100` | `TestDomainFetchAttemptsMatchesBusyBoxShell` |
| Downloaderwahl/-diagnose | Go verwendet derzeit `net/http`; Shell-Fallback-Kette `uclient-fetch`/`wget`/`curl` und `fetch_note()`-Fehlertexte sind noch offen | ausdruecklich nicht als 1:1 portiert markiert |

Verifiziert: elf BusyBox-AWK-Differentialfixtures und elf Golden-Dateipaare,
fokussierter Domain-Updater-Testblock, vollstaendiger Updater-E2E-Lauf,
gezielter Parser-/Updater-Race-Lauf, `go vet ./...`, `go test ./... -run '^$'`,
`go build ./...`, Cross-Builds amd64/arm64/armv7/MIPSLE-softfloat,
`make verify-layout`, POSIX-`sh -n`, BusyBox-`ash -n` und Install-Staging.
Vollstaendige `go test ./...`-Suite, breiter Race-Lauf und Hardwaretests sind
nicht abgeschlossen. Details: `CHANGES-Go204.md`.
---

## Go203 – rpcd `update_domains` / `restart` und OpenWrt-Updater-Lifecycle

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| `restart`: Prozessaufruf | fester `/etc/init.d/trafficchart restart`-Pfad, asynchron ohne Warten, stdout/stderr nach `/dev/null`, identische JSON-Antwort auch bei fehlendem Init-Skript; fehlgeschlagener `/dev/null`-Redirect erzeugt die Shell-Diagnose auf stderr, ohne die Erfolgsantwort zu aendern | `TestRPCMutationMethodsEndToEndMatchesUnmodifiedShell` |
| Prozessgruppe/Session | Kindprozess behaelt PGID und SID des Aufrufers wie Shell-`&`; kein zusaetzliches `setsid` | derselbe E2E-Test liest `/proc/self/stat` im Kindprozess |
| `update_domains`: Runtime-Verzeichnis | `umask 077`, sichere finale Pfadkomponente, separates `chmod 700`; Symlink und regulaere Datei werden abgelehnt | derselbe E2E-Test |
| `update_domains`: Log und Updater | `/var/run/trafficchart/domains-update.log` wird effektiv `0600` und truncierend geoeffnet; fehlgeschlagene Umleitung beeinflusst den RPC-Erfolg nicht; fehlender/nicht ausfuehrbarer Updater schreibt den BusyBox-Fehlertext bytegenau ins Log | derselbe E2E-Test |
| Updater-Installationspfad | `/usr/libexec/trafficchart-domains-update` ist ein Symlink auf `trafficchartd`; `argv[0]` dispatcht zum `domains-update`-Helper | `make install`-Staging plus chroot-Dispatch |
| procd-Updater-Lifecycle | DNS aus: kein Prozess; Auto-Update: ein `--watch`-Worker; manueller Modus: Bootstrap nur bei fehlendem Cache, sonst kein Worker | `TestOpenWrtDomainUpdaterStartupMatchesOriginalLifecycle` |

Verifiziert: Mutations-RPC-E2E samt Race-Lauf (einschliesslich fehlerhaftem
`/dev/null`-Redirect), Init-Skript-chroot-Test, vorherige RPC-End-to-End-
Regressionen fuer Gruppen, Status, Reset und Live/History-Stats,
Daemon-Tests, Testkompilierung aller Pakete, `go vet`, Build, amd64/arm64/armv7/
MIPSLE-softfloat-Cross-Builds, OpenWrt-Layout, Shellsyntax, gofmt und Install-
Staging. Ein kombinierter E2E-Sammellauf ueberschritt das Fuenf-Minuten-Limit;
`go test ./...` ist nicht vollstaendig abgenommen. Router-/NSS-Hardwaretests
bleiben offen. Details: `CHANGES-Go203.md`.

---

## Go202 – rpcd `get_domain_groups` End-to-End

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| Gruppenpfad | ausschliesslich `/tmp/trafficchart-db/groups`; `TC_DOMAIN_GROUPS` wird ignoriert | `TestRPCDomainGroupsEndToEndMatchesUnmodifiedShell` |
| Antwortbytes | Originale Feldreihenfolge `groups` vor `available`, exaktes LF | derselbe E2E-Test und die Empty-/Missing-Unit-Tests |
| AWK-/sort-Verhalten | ASCII-Regex ohne Trim, Duplikate entfernen, sortieren, letzter Datensatz ohne LF | derselbe E2E-Test und `TestRPCDomainGroupsMatchesShippedBusyBoxAWK` |
| Pfad-/I/O-Faelle | fehlend, leer, unlesbar, Symlink, defekter Symlink und Verzeichnis einschliesslich stderr/Exitstatus | derselbe E2E-Test im privaten chroot |

Verifiziert: vollstaendiger RPC-Testfilter (`go test ./internal/traffic -run
'TestRPC'`), neuer `get_domain_groups`-E2E-Test samt gezieltem Race-Lauf,
Daemon-Pakettests, Testkompilierung aller Pakete, `go vet ./...`,
`go build ./...`, OpenWrt-Layout, Shellsyntax und gofmt. Vollstaendige
Projekttestsuite, Cross-Architektur-Builds und Hardwareabnahme wurden in Go202
nicht ausgefuehrt. Offen: `restart`-/`update_domains`-E2E und die allgemeine
Gesamtsystemabnahme. Details: `CHANGES-Go202.md`.

---

## Go201 – rpcd `get_domain_status` und `reset_history` End-to-End

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| `get_domain_status`: feste Pfade | ausschliesslich `/tmp/trafficchart-db/state` und `/var/run/trafficchart-domains.update.lock`; keine `TC_DOMAIN_*`-Overrides | `TestRPCDomainStatusEndToEndMatchesUnmodifiedShellInChroot` |
| Status-State und Ausgabe | Shell-`sed`/Command-Substitution, Duplikate, fehlende Datei, rohe Zahlen, `printf`-Feldreihenfolge und Quote/Backslash/CR-Escaping | derselbe E2E-Test |
| Status-Lock und Zeittext | Stale-`RUNNING` wird vor CR-Bereinigung bewertet; BusyBox-`date`-Texte bleiben bytegetreu | derselbe E2E-Test, BusyBox flock-Testhelper |
| `reset_history`: PID-/Prozesspruefung | `kill -0`, Legacy-cmdline `trafficchart-agg`, falsche Prozesse und literal verwendeter `/proc/$AGG_PID`-Pfad; fuehrende Nullen verhalten sich wie Shell | `TestRPCResetHistoryEndToEndMatchesUnmodifiedShell`, `TestRPCResetHistoryAggregatorCommandLineIdentity` |
| Runtime-Verzeichnis | Symlink-Schutz, Erstellung und separates `chmod 700`, getrennte Shell-Fehlerantworten | `TestRPCResetHistoryEndToEndMatchesUnmodifiedShell` |
| Request-Publikation | Token `AGG_PID.$$.$(date +%s)`, private Temp-Datei, atomarer Hardlink, vorhandene Requests nicht ueberschreiben | derselbe E2E-Test |
| ACK/Timeout/Exitstatus | 24 Checks vor je einem Sleep, korrekte ACK-Erkennung, nur eigener Request wird bei Timeout entfernt, Shell-Exitstatus 1 fuer Fehler | derselbe E2E-Test, inklusive 24-Sekunden-Timeout |

Verifiziert: vollstaendiger RPC-Testfilter (`go test ./internal/traffic -run TestRPC`) samt beider E2E-Tests,
gezielter Race-Lauf, Daemon-Pakettests, Testkompilierung aller Pakete,
`go vet ./...`, `go build ./...`, OpenWrt-Layout und Init-Shellsyntax. Der
breite Race-Lauf der beiden E2E-Harnesses ueberschritt das Zeitlimit. Offen:
volle Projekttestsuite, `restart`-/`update_domains`-E2E, Cross-Architektur-Builds
und Hardwareabnahme. Details: `CHANGES-Go201.md`.

---

## Go200 – rpcd `get_stats` End-to-End

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| History-Tor | History-Zweig bei Teilstring `"history"` im Request-Text, sonst Live-Pfad (auch bei ungueltigem JSON) | `TestRPCGetStatsHistoryEndToEnd...` |
| Request-Auslese | jshn-Semantik: Top-Level-Schluessel, Leading Zeros, Bool/null/Container/Double-Konvertierung, int64-Saettigung | `TestRPCGetStatsHistoryEndToEnd...` (mit `TC_TEST_JSHN_DIR`) |
| Live-Pfad | Fehlertexte mit Leerzeichen, `classes.json` unveraendert ohne zusaetzliches `\n` | `TestRPCGetStatsLiveEndToEnd...` |

Offen: json-c-Erweiterungen in Requests; `restart`/`update_domains`/`reset_history`/
`get_domain_status` nicht End-to-End verglichen.

---

## Go199 – Spaet eintreffende apps.map-Labels

| Bereich | Stand | Nachweis |
|---|---|---|
| Label trifft waehrend des Holds ein / wird verfeinert / geaendert / entfernt | identisch zum Original | `TestAggregatorSeedLateLabelsMatchShippedTrafficchartAggUnderControlledClock` |
| Leere Map im ersten Poll (`namap == 0`, kein Hold) und spaetere Labels | identisch | Variante `startempty` |
| Map-Neuladen nur bei geaenderter `apps.map.ver` | identisch (Aenderung zwischen Polls) | dieselbe Harness, Seeds 81-83, 900-907 |

Kein Produktivcode geaendert. Offen: Aenderungen waehrend eines Polls, fehlende
`.ver`, kombinierte DNS/SNI-Aenderungen, Uhrspruenge, NSS-/PPE-Hardware.

---

## Go198 – APP_HOLD/GONE_GRACE unter gesteuerter Uhr

| Bereich | Stand | Nachweis |
|---|---|---|
| APP_HOLD (Default, 1, 5, 2.5, -2) | identisch zum Original | `TestAggregatorSeedHoldAndGoneGraceMatchShippedTrafficchartAggUnderControlledClock` |
| GONE_GRACE (Default, 1, 2, 2.5) inkl. Flow-Luecken und Neuaufnahme | identisch | dieselbe Harness, Seeds 71-73, 700-705, 800-807 |
| Harness-Rennen `load.interval` (Uhr vor `work_elapsed`) | behoben (wartet auf `sleep` des Originals) | 5/5 Wiederholungen, voller Lauf |

Kein Produktivcode geaendert. Offen: Uhrspruenge/Intervalle != 1 s, Labels
waehrend des Holds, NSS-/PPE-Hardware.

---

## Go197 – Verifikationsabschluss Go196, Seed-Sweep

Gesamtsuite `internal/traffic` 948/948 bestanden (BusyBox ohne Applet-Praeferenz),
Race-Filter History/Persist/Calibration 106/106 ohne Data Race, vet/Build auf
amd64/arm/mipsle/arm64 sauber, Seed-Sweeps (Seeds 500-506, 600-605) ohne
Abweichung. Kein Produktivcode geaendert. Offen: NSS-/PPE-Hardware,
wanduhrabhaengiges Verhalten.

---

## Go196 – L2-Kalibrierungs-Mirror und Fehlerstatus

Go196 behandelt die lokale `l2.cal` wie das Shell-Original als notwendige
Quelle fuer den persistenten Kalibrierungs-Mirror. Sind Kalibrierungsdaten im
Arbeitsspeicher vorhanden, die lokale Datei fehlt aber, schlaegt der Ziel-Write
jetzt fehl und das Ziel wird fuer den 60-Sekunden-Retry getrennt, statt faelschlich
als `ok` gemeldet zu werden.

Differentialtest: `TestMissingLocalCalibrationMirrorFailsLikeShippedBusyBoxAWK`
gegen die extrahierte BusyBox-AWK-Funktion `persist_flush_one()`. Der Test wurde
auch gegen die alte Go-Implementierung ausgefuehrt und reproduzierte dort den
falschen Erfolgsstatus. History-/Persistence-/Calibration-Filter, gezielter
Race-Test, Daemon-Test, projektweites Vet, Build, Testkompilierung aller Pakete,
OpenWrt-Layout, Init-Shellsyntax und gofmt bestanden. Der breite Race-Filter
ueberschritt fuenf Minuten; volle Suite, Cross-Builds und Hardwareabnahme bleiben
offen. Details: `CHANGES-Go196.md`.

---

## Go195 – Persistence-Wiederanlauf und Pending-Zaehler bei Teilfehlern

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| Re-Attach nach fehlgeschlagener Konfliktkompaktierung | ein erkannter `pconflict`-Marker bleibt bis zum erfolgreichen Replace erhalten, auch wenn der urspruengliche Konflikt-Zeitstempel aus dem Runtime-Keep-Fenster faellt | `TestPersistenceAttachPreservesPendingConflictCompactionLikeShippedAWK` |
| Mehr-Tier-Flush mit Teilfehler | Nach Attach-/Mount-/Flush-Fehlern werden Pending-Zaehler fuer alle Ziele und alle Tiers neu berechnet; nicht erreichte Tiers bleiben sichtbar pending | `TestPersistencePartialTierFailureRecountsAllPendingLikeShippedAWK` |

Verifiziert: History-/Persistence-Testfilter, beide neuen BusyBox-AWK-
Differentialtests mit Race Detector, Daemon-Pakettests, Testkompilierung aller
Pakete, fokussiertes `go vet`, `go build ./...`, statische Cross-Builds fuer
amd64/arm64/armv7/MIPSLE-softfloat, OpenWrt-Layout, Init-Shellsyntax und gofmt.
Die vollstaendige `go test ./...`-Suite ueberschritt das Fuenf-Minuten-Limit;
Hardwareabnahme und vollstaendige funktionale 1:1-Paritaet bleiben offen.
Details: `CHANGES-Go195.md`.

---

## Go194 – History-Trim und Persistence-Zeitstempelmarker

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| Attach/Merge mit `HistoryKeep`-Trim | `savedTime` enthaelt nur externe Archivzeitstempel, die `persist_merge()` und anschliessendes `hist_trim()` ueberleben; `rows` zaehlt weiterhin physische Archivzeilen | `TestPersistenceSavedTimestampMarkersFollowHistoryTrimLikeShippedAWK` |
| Laufendes History-Append | Zeitstempelmarker werden fuer jeden durch `hist_trim()` entfernten Runtime-Record aus allen Persistence-Zielen geloescht | derselbe Differentialtest |
| Doppelte Zeitstempel | Entferntes Duplikat loescht den Zeitstempelmarker auch dann, wenn ein weiteres Duplikat im Runtime-Fenster verbleibt | derselbe Differentialtest |

Verifiziert: kompletter History-/Persistence-Testfilter, neuer BusyBox-AWK-
Differentialtest mit und ohne Race Detector, Daemon-Pakettests, fokussiertes
`go vet`, `go build ./...`, OpenWrt-Layout, Init-Shellsyntax und gofmt. Vollstaendige
Projekttestsuite, breiter Race-Lauf, Cross-Architekturen und Hardwareabnahme
bleiben offen. Details: `CHANGES-Go194.md`.

---

## Go193 – Persistence-Startretry und finaler Shutdown-Attach

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| Startup-Attach mit Dateisystemfehler | `InitPersistence()` bewahrt `persist_fail(..., "fs", 300)` statt die Frist auf 60 Sekunden zu ueberschreiben | `TestPersistenceInitialAttachFailureRetryMatchesShippedBusyBoxAWK` |
| Finaler Shutdown bei Mount-Wait | `hist_final()` versucht ein wartendes Ziel sofort erneut, auch vor Ablauf der normalen 30-Sekunden-Frist | `TestFinalPersistenceFlushAttachRulesMatchShippedBusyBoxAWK` |
| Finaler Shutdown nach Filesystemfehler | bei `p_why == "fs"` wird kein erneuter Attach versucht, selbst wenn die regulare Retry-Frist abgelaufen ist | derselbe Differentialtest |

Verifiziert: History-/Persistence-Testfilter, beide neuen BusyBox-AWK-Differentialtests
mit Race Detector, Daemon-Pakettests, fokussiertes `go vet`, `go build ./...`,
OpenWrt-Layout und Init-Shellsyntax. Die vollstaendige `internal/traffic`-Suite
und der breite Race-Filter ueberschritten das 120-Sekunden-Limit. Der amd64-
Cross-Build bestand; der Cross-Build wurde waehrend arm64 beendet, daher sind
arm64/armv7/MIPSLE fuer Go193 nicht abgenommen. Reale Hardwareabnahme bleibt offen.

---

## Go192 – atomarer Persistence-Attach und physische JSONL-Zeilenzaehlung

| Bereich | Paritaetsverhalten | Testnachweis |
|---|---|---|
| Attach/Restore ueber mehrere Tiers | externe Archive und Runtime-Mirrors werden vor dem ersten Merge vollstaendig gelesen; ein spaeterer Lesefehler hinterlaesst keine teilweise gemergte History | `TestPersistenceAttachReadsAllEnabledArchivesBeforeMerging` |
| Flush/Append-Zeilenzaehlung | physische JSONL-Datensaetze bleiben getrennt von eindeutigen Zeitstempelmarkern; Append addiert echte Records, Replace setzt die neue Record-Anzahl | `TestPersistenceAppendRetainsPhysicalJSONLRowCountLikeShippedAWK` |

Verifiziert: beide neuen BusyBox-AWK-Differentialtests, fokussierte History-/Persistence-Tests,
Daemon-Pakettests, fokussiertes `go vet`, Build, OpenWrt-Layout und Shellsyntax.
Vollstaendige Projekttestsuite und Race-Abnahme blieben offen.

---

## Go191 – History-JSONL-Zeilengrenzen und Persistence-Restore

| Bereich | Stand | Nachweis |
|---|---|---|
| Persistierte JSONL-Zeilen | kein Trim oder CRLF-Normalisierung; Whitespace-Praefix/-Suffix, CR aus CRLF und Leerzeilen werden wie `hist_valid()` verworfen und markieren das Archiv als beschaedigt | `TestPersistedHistoryJSONLLineBoundariesMatchShippedBusyBoxAWK` |
| History-Archivvalidierung | bestehende Feld-/Shape-Regeln unveraendert differential gegen extrahierte BusyBox-AWK-Funktionen | `TestHistoryArchiveValidationMatchesShippedBusyBoxAWK` |
| `persist` mit konfiguriertem Ziel | Start-/Restore-Pfad verglichen; 5m-, 1h- und 1d-Archive werden aus `/tmp/mnt` gelesen und wiederhergestellte History-Arrays verglichen | `TestAggregatorSeedPersistenceRestoreMatchesShippedTrafficchartAggUnderBusyBox` |
| Ziel-Schreiben, Flush, Retry, Unmount/Remount | weiterhin nicht vollstaendig differential abgedeckt | offen |

Der Shell-Helper wird im Test unveraendert unter BusyBox ausgefuehrt; nur der im
Shell-Aggregator fest verdrahtete Helper-Aufruf wird auf einen temporaeren
Wrapper umgeleitet. Keine Installation in `/usr/libexec`.

---

## Go190 – Seed-Vergleich `load`/`persist`, Ursache der TC-Testfehler

| Bereich | Stand | Nachweis |
|---|---|---|
| `load.entries/interval/interval_max/saturated` | identisch (`work_ms` ausgenommen) | `TestAggregatorSeed*` (55 Laeufe) |
| `persist` ohne Ziel (`off`) | identisch | dieselben Tests |
| `persist` mit Ziel | **nicht verglichen** (fester Helper-Pfad, Wanduhr, Mounts) | – |
| TC-Sample-/PPE-Filter-Tests | Fehler lagen am applet-bevorzugenden Ubuntu-BusyBox; mit `scripts/build-test-busybox.sh` bestanden, sonst Skip mit Begruendung | `TestTCSampleMatchesShippedTrafficchartTC`, `TestPPEWANFilterMatchingIsCaseSensitiveLikeBusyBoxGrep` |

Kein Produktivcode geaendert.

---

## Go189 – `rate`/`top_flows` im Seed-Differential

| Bereich | Portierte Semantik | Testnachweis |
|---|---|---|
| `un_rx_conf`/`un_tx_conf` | `0/0` bis zum ersten `un_update()` mit TC-Daten | `TestAggregatorSeed*` (`rate`-Vergleich) |
| `top_flows[].port` | leer bei Protokollen ohne `dport` (icmp, icmpv6, gre, ...) | `TestAggregatorSeedIPv6*` (`top_flows`-Vergleich) |

Nicht bestanden in der Pruefumgebung (auch auf Go188): `TestTCSampleMatchesShippedTrafficchartTC`,
`TestPPEWANFilterMatchingIsCaseSensitiveLikeBusyBoxGrep`; Ursache ungeklaert.
Offen: `persist`/`load`, wanduhrabhaengiges Verhalten, Hardwareparitaet.

---

## Go188 – Persistence-Retry- und Flush-Timer wie `persist_tick()`

| Bereich | Portierte Semantik | Testnachweis |
|---|---|---|
| Retry unabh. von `PERSIST_SEC` | Ziel-Retry wird bei jedem Maintenance-Poll geprueft; das Flushintervall begrenzt nur den periodischen Flush | `TestPersistenceMountRetryIsIndependentOfPersistInterval`; BusyBox-Referenztest |
| Fehlender Mount | Retry nach 30 Sekunden | `TestPersistenceMountRetryIsIndependentOfPersistInterval`; `persist_fail()`-AWK-Referenz |
| Attach-/Filesystemfehler | Retry nach 300 Sekunden | `TestPersistenceAttachFilesystemFailureUsesFiveMinuteRetry`; `persist_fail()`-AWK-Referenz |
| Schreibfehler | Retry nach 60 Sekunden | `TestPersistenceWriteFailureUsesOneMinuteRetry` |
| Erfolgreiches Attach | sofortiger Flush nach erneutem Attach, auch wenn `PERSIST_SEC` noch nicht faellig ist | `TestPersistenceRetryCadenceMatchesShippedBusyBoxAWK`; produktive Attach-/Flush-Verzweigung |
| Zukunftszeilen | Catch-up-Check laeuft bei jedem Poll und kann sofortiges Re-Attach ausloesen | `FlushPersistence()`-Maintenancepfad |

Verifiziert: BusyBox-AWK-Referenz fuer die Originalfunktionen `persist_tick()` und
`persist_fail()`, drei Go-Retry-Regressionen, History-/Persistence-Testfilter mit
und ohne Race Detector, Projekt-Testkompilierung, `go vet ./...`, statische
Builds amd64/arm64/armv7/MIPSLE-softfloat sowie OpenWrt-Layout und Shellsyntax.
Die uneingeschraenkte Gesamttestsuite und reale Hardwareabnahme sind offen.

---

## Go187 – History-Archivvalidierung wie `hist_valid()` aus BusyBox-AWK

| Bereich | Portierte Semantik | Testnachweis |
|---|---|---|
| Feldreihenfolge | Top-Level-Felder `t,dt,in,out,a,d,h,sh`; `sh` in der Reihenfolge `rx,tx` | `TestHistoryArchiveValidationMatchesShippedBusyBoxAWK` |
| Kompaktes Archivformat | kein Whitespace ausserhalb von Strings; Leerzeichen in Labels bleiben erlaubt | derselbe Differentialtest |
| Steuerbytes und Map-Keys | Backslash, C0-Steuerbytes, DEL und leere Map-Keys werden verworfen | derselbe Differentialtest |
| App-/Host-Tupel | ausschliesslich `[in,out]` oder `[in,out,relations]`; keine Extra-Felder oder leeren Relations | derselbe Differentialtest |
| Device-Tupel | `[in,out]`, `[in,out,label]`, `[in,out,relations]` und `[in,out,label,relations]` | gueltige Label-/Relations-Fixtures im selben Test |

Verifiziert: 13/13 BusyBox-AWK-Differentialfixtures, History-/Persistence-
Testfilter mit und ohne Race Detector, Projekt-Testkompilierung, `go vet ./...`,
statische Cross-Builds amd64/arm64/armv7/MIPSLE-softfloat, OpenWrt-Layout und
Shellsyntax. Der uneingeschraenkte Projekt-Testlauf ueberschritt das aeussere
Zeitlimit; Gesamtsuite und reale OpenWrt-/NSS-/PPE-Hardwareabnahme bleiben offen.

---

## Go186 – Capture-Filter- und Demux-Portierung

| Bereich | Portierte Semantik | Testnachweis |
|---|---|---|
| TLS-Port-Richtung | TLS-Portliste wird wie `dst port` nur auf Zielports angewendet; DNS-Port 53 bleibt in beiden Richtungen zulaessig | `TestNativeCaptureBPFRestrictsDirectTransportPorts` |
| IPv4 `FILTER_FULL` | `16 03` am IHL/TCP-data-offset oder `ip.total_length > O4 && <= O4+600` | `TestNativeCaptureMatchesLegacyFullSNIFilter` |
| IPv6 `FILTER_FULL` | `16 03` am festen `40+offset` oder `ip6.payload_length > O6 && <= O6+600`; feste Originaloffsets bleiben erhalten | derselbe Test, IPv6-Untertests |
| Demux | DNS beide Richtungen; SNI nur TLS-Zielports und nur nach `FILTER_FULL` | `TestNativeCaptureAppliesFilterFullOnlyToSNI` |
| DNS-Unabhaengigkeit | SNI-Filter blockiert DNS-over-UDP/TCP nicht | Integrationstest mit DNS-Pending-Zustand |

Gezielte Capture-/DNS-/SNI-Tests bestehen mit und ohne Race Detector.
Projekt-Testkompilierung, `go vet ./...`, OpenWrt-Layout, BusyBox-Syntax und
statische amd64-/arm64-/armv7-/MIPSLE-softfloat-Builds bestehen. Ein breiter kombinierter
Suchlauf `Capture|SNI|DNS` ueberschritt 300 Sekunden; Gesamtsuite, MIPSLE und
Hardwareabnahme bleiben offen.

---

## Go185 – Aggregator-Prozessgeneration und Stop-Protokoll

| Bereich | Go185-Portierung | Testnachweis |
|---|---|---|
| Vorgängerinstanz | PID-Datei lesen, nur dezimale Shell-PIDs akzeptieren, bis zu 20 Sekunden auf den alten `trafficchart-agg`- oder `trafficchartd`-Prozess warten | `TestWaitForPreviousAggregator*`, `TestAggregatorCommandLineRecognizesOnlyAggregatorProcesses` |
| Request-Generation | `stop.req` und `reset.req` vor Uebernahme der neuen PID-Generation entfernen | `TestClearAggregatorGenerationRequestsRemovesOnlyStopAndReset` |
| PID-Eigentum | Eine abgeloeste Generation konsumiert keine Requests und entfernt nicht die PID-Datei des Nachfolgers | `TestAggregatorPIDOwnershipProtectsNewGeneration` |
| Finaler Stop | leeres oder nichtleeres lesbares `stop.req` sowie TERM/INT/HUP werden am Poll-Timer-Rand verarbeitet; History und Persistenz werden final geschlossen | `TestAggregatorStopRequestAcceptsEmptyReadableFile`; Go-Hauptschleife verwendet `CloseAllHistoryAt()` |

Verifiziert: `go test ./cmd/trafficchartd -count=1` und gofmt. Vollstaendige
Projekttestsuite, projektweites `go vet`, Cross-Architekturen sowie reale
OpenWrt-/procd-/NSS-Hardwaretests bleiben offen.

---

## Go184 – `TC_DOMAINS_CHECK_INTERVAL`-Whitespace wie BusyBox-Shell

| Bereich | Go184-Angleichung | Testnachweis |
|---|---|---|
| Roher Environment-Wert | `parseDomainWatchInterval()` trimmt den Wert nicht vor der ASCII-Ziffernpruefung | `TestDomainWatchIntervalMatchesShippedBusyBoxShell` |
| Fuehrende/nachgestellte Spaces | `" 30"` und `"30 "` fallen wie Shell auf 21600 Sekunden zurueck | derselbe Test; 10/10 BusyBox-Differentialfaelle |
| Andere Zeichen | eingebetteter Tab/Newline, Vorzeichen und `0` werden wie Shell abgelehnt | derselbe Test |
| Gueltige Werte | `1`, `001` und `21600` bleiben wie Shell gueltig | derselbe Test |

Verifiziert: Domain-Update-/YAML-/Publish-Testfilter, 10/10 BusyBox-Shell-
Differentialfaelle, gezielter Race-Lauf, `go test ./internal/traffic -run '^$'`,
`go vet ./internal/traffic`, gofmt und statischer amd64-Build.
`go test ./... -run '^$'` ueberschritt das aeussere Zeitlimit; vollstaendige
Projektsuite und Cross-/Hardware-Abnahme bleiben offen.

---

## Go183 – `tc_detect_wan_dev()`-Argumentsemantik fuer `wan_dev`

| Bereich | Go183-Angleichung | Testnachweis |
|---|---|---|
| Rohwert aus UCI | `tc_detect_wan_dev()` uebergibt `$cfg` als einen gequoteten Wert; Go trimmt oder splittet ihn nicht | `TestDetectedWANDevicePassesConfiguredWANDevAsOneShellWord` |
| Sysfs-vs.-Whitelist | wie `tc_dev_of()` wird der unveraenderte Wert vor dem Sysfs-Existenztest validiert | derselbe Test, Negativfall ` eth0 ` |
| PPE-/ubus-Aufloesung | `tc_ppe_port_for_iface()` validiert den rohen logischen Namen vor dem ubus-Aufruf | derselbe Test und TC-/PPE-Regressionen |
| Default-Route-Fallback | ein ungueltiger gesamter `wan_dev`-String faellt auf dieselbe Route wie das BusyBox-Original zurueck | 4/4 neue BusyBox-Differentialfaelle |

Verifiziert: neuer Differentialtest 4/4, Default-Route-Test (14 Fixtures),
`tc_resolve`-Shellworttest (4 Fixtures), fokussierte TC-/PPE-/WAN-Tests mit
und ohne Race Detector, Projekt-Test-Compile, `go vet`, `gofmt`, OpenWrt-Layout,
Shellsyntax und statischer amd64-Build. Der vollstaendige `internal/traffic`-
Paketlauf ueberschritt das aeussere 300-Sekunden-Limit; Gesamtsuite und
arm64-/armv7-/mipsle-Builds sind nicht abgenommen. Hardwareparitaet bleibt
offen.

---

## Go182 – PPE-WAN-Filtertext wie case-sensitive BusyBox-Grep

| Bereich | Go182-Angleichung | Testnachweis |
|---|---|---|
| `dst_mac`-Suche | byte-/case-sensitive Textsuche wie `grep -Fq "dst_mac $mac"` | `TestPPEWANFilterMatchingIsCaseSensitiveLikeBusyBoxGrep` |
| `skbedit priority` | case-sensitive Regex wie das Original-`grep -Eq`; `8` und `0x08` bleiben gueltig | derselbe BusyBox-Differentialtest |
| Sysfs-MAC | keine Kleinschreibung vor dem Vergleich; exakt der Text aus `address` wird verwendet | derselbe Test: uppercase match/mismatch |
| Negativfaelle | `DST_MAC` und `SKBEDIT PRIORITY` werden wie vom Original abgelehnt | derselbe Test |

Verifiziert: 6/6 BusyBox-Differentialfaelle, neuer Test mit Race Detector,
fokussierte PPE-/TC-Referenztests, Projekt-Test-Compile, `go vet`,
OpenWrt-Layout, Shell-Syntax und `gofmt`. Der amd64-Cross-Build wurde erstellt;
der kombinierte Cross-Build wurde beim naechsten Architektur-Build durch das
aeussere Zeitlimit beendet. Vollstaendige Projektsuite und echte
OpenWrt-/NSS-/PPE-Hardwareparitaet bleiben offen.

---

## Go181 – Mapmarker nach erfolgreichem Host-Refresh

| Bereich | Go181-Angleichung | Testnachweis |
|---|---|---|
| DNS-Live-Map | `dnsMapVersion` wird nach jedem erfolgreichen Host-Refresh geleert, unabhaengig von einer MAC-Signaturaenderung | `TestSuccessfulHostRefreshInvalidatesDNSAndSNIMapsLikeBusyBoxAWK` |
| DNS-Retained-Map | `dnsOldMapVersion` wird wie AWK `dns_old_ver` ebenfalls bedingungslos invalidiert | derselbe Differentialtest |
| SNI-Map | `sniMapVersion` wird wie AWK `sni_map_ver` zurueckgesetzt | derselbe Differentialtest |
| Gleichbleibender Marker | geaenderte `dns.map`, `dns.old` und `sni.map` werden nach erfolgreichem Refresh auch bei unveraendertem `.ver`-Inhalt erneut eingelesen | derselbe End-to-End-Test gegen die echte BusyBox-AWK-Funktion und Go |
| Fehlerpfad | fehlgeschlagener Hosts-Refresh invalidiert keine Map-Generation | Negativfall im selben Test |

Verifiziert: neuer Differentialtest, DNS-/SNI-/RDNS-Regressionsfilter, neuer
Differentialtest separat mit Race Detector, `go vet ./...`, Projekt-Test-Compile,
statische amd64-/arm64-/armv7-Builds, OpenWrt-Layout und Shell-Syntax. Der
breite gemeinsame Race-Lauf ueberschritt das aeussere Zeitlimit. Auch
`go test -p 1 ./... -count=1 -timeout=180s` ueberschritt das aeussere Limit
nach dem `cmd/trafficchartd`-Paket; die vollstaendige Projektsuite ist nicht
abgenommen. Reale OpenWrt-/NSS-/PPE-Hardwareparitaet bleibt offen.

---

## Go180 – DNS-MAC-Scope ueber IPv6-Identitaetsgedaechtnis

| Bereich | Go180-Angleichung | Testnachweis |
|---|---|---|
| DNS-Map-Alias | Client-MAC beim Einlesen von `dns.map` ueber `mac_of()`: aktuelle Nachbartabelle, gespeichertes `amac`, danach `iidmac` | `TestDNSMACAliasesUseRememberedIPv6IdentityLikeBusyBoxAWK` |
| DNS-Old-Alias | dieselbe Client-MAC-Aufloesung beim Einlesen von `dns.old` | `TestDNSOldMapMACAliasUsesRememberedIPv6AddressLikeBusyBoxAWK` |
| DNS-Lookup | `dnsFind()` verwendet `Aggregator.macOf()` statt nur `ipMAC`; bestehende DNS-Prioritaet bleibt unveraendert | `TestDNS`-Paketfilter; DNS-Seed-Differential 4/4 |
| Cache-Invalidierung | `ipMAC`, `amac`, `iidMAC` und IID-Mehrdeutigkeiten werden in die Signatur der DNS-Scopes aufgenommen; Aenderungen erzwingen bei unveraendertem `.ver`-Marker einen Neuaufbau | beide neuen MAC-Gedaechtnis-Regressionsfaelle |

Verifiziert: gesamter `TestDNS`-Filter, DNS-Seed-Differential 4/4, SNI/DNS-
Prioritaets-Differential 4/4, neue MAC-Gedaechtnisfaelle mit Race Detector,
`go vet ./...`, Projekt-Test-Compile, statischer amd64-Build, OpenWrt-Layout
und Shell-Syntax. Ein kombinierter Sammellauf mehrerer Aggregator-Seedgruppen
ueberschritt das aeussere Zeitlimit. Vollstaendige Projektsuite und reale
OpenWrt-/NSS-/PPE-Hardwareparitaet bleiben offen.

---

## Go179 – QUIC-SNI-Fallback gegen den ausgelieferten Aggregator

| Bereich | Go179-Angleichung | Testnachweis |
|---|---|---|
| QUIC-Paarfallback | UDP/443 verwendet einen eindeutigen TCP-SNI-Namen desselben Client-/Server-Paars trotz abweichendem ephemeren Port | `TestAggregatorSeedQUICSNIFallbacksMatchShippedTrafficchartAggUnderBusyBox/unambiguous_TCP_SNI_names_same-client_QUIC_flow` |
| DNS-Vorrang | client-scoped DNS-Hostname bleibt fuer QUIC vor dem SNI-Paarfallback | derselbe Test: `client-scoped_DNS_hostname_remains_authoritative_for_QUIC` |
| Inbound-DNAT | globaler SNI-IP-Fallback verwendet fuer WAN-initiiertes UDP/443 denselben klassifizierten `rawrem`-Key wie AWK | derselbe Test: `inbound_QUIC_uses_raw_remote_key_for_global_SNI_fallback` |
| Globale Mehrdeutigkeit | verschiedene SNI-Namen derselben globalen IP verhindern die QUIC-Zuordnung | derselbe Test: `ambiguous_global_SNI_does_not_name_inbound_QUIC` |

Verifiziert: vier BusyBox-AWK-/Go-End-to-End-Faelle; zusaetzliche einzeln
laufende DNS-, SNI/DNS-, Inbound-SNI-, ATTR-, Totals-, Proxy- und IPv6-Seed-
Differentialtests. Kombinierte Sammellaeufe und der breite SNI-Testfilter sind
nicht als bestanden ausgewiesen. Keine vollstaendige Gesamtsystem- oder
Hardwareparitaet behauptet.

---

## Go178 – Inbound-SNI-Globalfallback nach `rawrem`

| Bereich | Go178-Angleichung | Testnachweis |
|---|---|---|
| Globaler SNI-IP-Fallback | verwendet den von `classify()` bestimmten Remote-Key; bei WAN-initiiertem DNAT ist dies die Original-Quell-IP (`rawrem`), nicht `tuple.server` der Forward-Tuples | `TestAggregatorSeedInboundFlowSNIFallbacksMatchShippedTrafficchartAggUnderBusyBox/single_SNI_name_for_the_server_address_(global_fallback)` |
| Uebersetztes Inbound-Tuple | derselbe `rawrem`-Lookup benennt den Inbound-Host wie das AWK-Original, auch wenn der SNI-Datensatz aus der post-DNAT-Perspektive stammt | `.../SNI_row_for_the_translated_inbound_tuple` |
| Mehrdeutigkeit und Ablauf | globale IP-Namen bleiben bei mehreren SNI-Namen mehrdeutig; abgelaufene Eintraege bleiben inaktiv | `.../two_different_SNI_names_make_the_server_address_ambiguous`; `.../expired_SNI_name_is_ignored` |
| Differential-Fixture | Testpfade verwenden shell-sichere temporaere Verzeichnisse, sodass BusyBox-`sh` den Original-Aggregator wirklich ausfuehrt | derselbe vierteilige Inbound-SNI-Differentialtest |

Verifiziert: Inbound-SNI-Differentialtest 4/4, SNI/DNS-Seed-Differentialtest
4/4, neun gezielte SNI-Regressionstests samt Race-Lauf und `go vet ./...`.
Ein breiter SNI-Sammelfilter sowie die uneingeschraenkte Projekttestsuite sind
nicht als bestanden ausgewiesen.

---

## Go177 – TC-Topologie-Fixtures mit AWK-Feldtrennung

| Bereich | Go177-Angleichung | Testnachweis |
|---|---|---|
| Klassen-Fixtures | `filterTCTextByDevice()` nutzt AWK-Default-FS: ASCII-Space/Tab, nicht Unicode-Whitespace | `TestTCTextFixtureFiltersUseAWKFieldSeparators` |
| Filter-Fixtures | `filterTCTextByDeviceAndDirection()` trennt `dev`/`ingress` bytegetreu wie AWK; `mirred egress` bleibt Action-Inhalt | derselbe Regressionstest |
| Datensatzpraefix | nur fuehrende ASCII-Space/Tab-Zeichen werden entfernt; `TrimSpace`-Unicode-Normalisierung entfaellt | derselbe Regressionstest |

Gezielter TC-Topologie-/Filtertest bestanden. Der breite `internal/traffic`-
Lauf ueberschritt das aeussere Zeitlimit; keine Aussage ueber einen bestandenen
Gesamtpaket- oder Gesamtsuite-Lauf. Hardwareparitaet bleibt offen.

---

## Go176 – AWK-Double-JSON und Qdisc-Summen ausserhalb uint64

| Bereich | Go176-Angleichung | Testnachweis |
|---|---|---|
| `Sent`/`pkts` Shaper-JSON | Tokens werden immer als AWK-Double koerziert und erst mit `%.0f` gerundet; oberhalb `2^53` koennen Dezimal-Integer sichtbar gerundet werden | `TestTCDevStatsMatchesShippedAWK/Sent_and_packet_JSON_use_AWK_double_rounding_above_2^53`; `TestTCSampleMatchesShippedTrafficchartTC/Sent_JSON_AWK_double_rounding_is_separate_from_raw_TC_counters` |
| Aeussere Interface-Rohcounter | bleiben unabhaengig von der Shaper-JSON-Rundung als exakte Dezimalcounter erhalten | derselbe `Sent`-End-to-End-Differentialfall |
| Generische `mq`-Summen | Drop, ECN, Backlog, Overlimits und fq_codel-XStats bleiben als AWK-Double bis `classes.json` erhalten, auch oberhalb `uint64` | `TestTCDevStatsMatchesShippedAWK/multi-queue_oversized_health_and_xstats_stay_numeric_in_shaper_JSON`; `TestTCSampleMatchesShippedTrafficchartTC/generic_mq_oversized_qdisc_sums_remain_in_classes_JSON_while_ash_wraps` |
| Root-Qdisc-Gesundheitsfelder | einzelne Root-Drop-/ECN-/Backlog-/Overlimit-Werte oberhalb `uint64` werden nicht verworfen | `TestTCDevStatsMatchesShippedAWK/single_root_health_counters_above_uint64_remain_in_shaper_JSON` |
| CAKE-MQ Kind-/Tin-Summen | Health-, Flow- und Max-Length-Summen erhalten die AWK-Double-Zahl bis zur JSON-Grenze | `TestTCDevStatsMatchesShippedAWK/cake_mq_oversized_child_health_and_tin_metrics_remain_in_JSON` |
| ash-Counterstufe | JSON-Wert und nachgelagerter signed-64-Bit-Wrap bleiben getrennt; negativer Poll-Endwert wird nicht als unsigned Counter ausgegeben | `TestTCSampleMatchesShippedTrafficchartTC/generic_mq_oversized_qdisc_sums_remain_in_classes_JSON_while_ash_wraps` |

Der Qdisc-Differentialtest fuehrt die ausgelieferte BusyBox-AWK-Referenz aus;
der Sample-Differentialtest fuehrt `trafficchart-tc` mit BusyBox `ash` und
BusyBox `awk` aus. Die vollstaendige Projekttestsuite und reale Router-/NSS-
Hardwareparitaet bleiben offen.

---

## Go175 – NSS-XStat-Praesenz und AWK-Zahlenbereich

| Bereich | Go175-Angleichung | Testnachweis |
|---|---|---|
| NSS-Feldwahl | `nssfq_codel`-Felder bleiben praesent unabhaengig davon, ob der AWK-Double-Wert in `uint64` passt; nur tatsaechlich fehlende Felder fallen einzeln auf `nsstbl` zurueck | `TestTCDevStatsMatchesShippedAWK/generated_NSS_qf_oversized_xstats_remain_present_instead_of_falling_back_to_qt` |
| NSS expliziter Nullwert | ein vorhandenes `0` sperrt den `nsstbl`-Fallback, waehrend andere fehlende Felder unabhaengig zurueckfallen | `.../generated_NSS_qf_explicit_zero_wins_while_absent_fields_fall_back_independently` |
| Mehrere NSS-Filter | letzter `nssfq_codel`-Eintrag wird verwendet, auch wenn ein frueherer Filter mehr XStats hatte | `.../generated_NSS_last_qf_is_selected_even_if_an_earlier_filter_has_more_xstats` |
| NSS-Zahlenformat | Werte ausserhalb `uint64` bleiben als AWK-`%.0f`-Dezimalzahl in der JSON-Ausgabe erhalten | oversized NSS-XStat Differentialfall und `TestTCNSSAWKNumericPresenceSurvivesUint64Overflow` |
| Ash-Health-Akkumulator | nachgelagerte signed-64-Bit-Wrap-Konvertierung ist von der vorangehenden AWK-/JSON-Zahl getrennt | `TestTCNSSAWKNumericPresenceSurvivesUint64Overflow` |

Verifiziert: kompletter Qdisc-AWK- und `trafficchart-tc`-End-to-End-Differentialtest,
TC-/NSS-/Resolver-Testfilter und derselbe Race-Lauf, Projekt-Test-Compile,
Daemon-Pakettests, `go vet`,
OpenWrt-Layout, Shell-Syntax sowie statische Builds amd64/arm64/armv7. Die
uneingeschraenkte Gesamttestsuite und reale NSS-Hardwareparitaet bleiben offen.

---

## Go174 – CAKE-MQ-Metrikgenerationen und abgeschnittene TC-Zeilen

| Bereich | Go174-Angleichung | Testnachweis |
|---|---|---|
| CAKE-MQ `hascake` | CAKE-Kind-Header ersetzen Root-`target`/`limit` nur nach `memory used:`, Tin-`target` oder `sp_flows` | `TestTCDevStatsMatchesShippedAWK/cake_mq_child_without_CAKE_metric_rows_does_not_replace_root_display_fields` |
| CAKE `hasfl` | `sp_flows` setzt die Flow-Gueltigkeit; fehlendes `bk_flows` wird dann als Null koerziert, `bk_flows` allein reicht nicht | `TestTCDevStatsMatchesShippedAWK/CAKE_Tin_counters_remain_distinct_from_fq_codel_xstats_rows`; `.../bk_flows_and_max_len_without_a_hascake_row_do_not_contribute` |
| CAKE `max_len` vs. fq `maxpacket` | Tin-Maximum bleibt separat von fq_codel-`mp`; `new_flows_len` ueberschreibt keine CAKE-Tin-Zaehler | derselbe `CAKE_Tin_counters...`-Differentialfall |
| Fehlende `Sent`-Operanden | fehlende `dropped`-/`overlimits`-Werte koerzieren wie AWK zu Null, ohne Panic | `TestTCDevStatsMatchesShippedAWK/missing_dropped_and_overlimits_operands_coerce_to_AWK_zero` |
| Abgeschnittene `maxpacket`-Zeile | die AWK-Schleifengrenze `i < NF` behaelt ein letztes `ecn_mark` ohne Operand unberuecksichtigt | `TestTCDevStatsMatchesShippedAWK/truncated_maxpacket_xstats_fields_coerce_to_AWK_zero` |

Verifiziert: kompletter `TestTCDevStatsMatchesShippedAWK`, breite TC-/PPE-/NSS-/
History-/Wi-Fi-/Link-/Reset-/RateSync-Testgruppe und derselbe Race-Lauf,
projektweiter Test-Compile, Daemon-Pakettests, `go vet`, OpenWrt-Layout,
Shell-Syntax sowie statische Linux-Builds amd64/arm64/armv7. Die uneingeschraenkte
Gesamttestsuite und reale OpenWrt-/Qualcomm-Hardwareparitaet bleiben offen.

---

## Go173 – BusyBox-ash signed 64-bit TC-Summen

| Bereich | Go173-Angleichung | Testnachweis |
|---|---|---|
| RX-/TX-Byte-Summen | signierte 64-Bit-Shell-Arithmetik mit Wraparound; negative Summen sind fuer `tc_update()` nicht verfuegbar, bleiben aber als JSON-`iface`-Wert erhalten | `TestTCSampleMatchesShippedTrafficchartTC/two_raw_WAN_sums_wrap_signed_BusyBox_shell_arithmetic` |
| RX-/TX-Paketsummen | dieselbe unabhängige ash-Arithmetik wie in `RXP_SUM` / `TXP_SUM` | derselbe Zwei-WAN-Raw-Counter-Fall |
| Drop-/ECN-/Backlog-Summen | jedes shell-Akkumulatorfeld wrappt separat; negativer Drop-Wert invalidiert weder positive ECN- noch Backlog-Werte | `TestTCSampleMatchesShippedTrafficchartTC/multi-WAN_health_sums_wrap_signed_BusyBox_shell_arithmetic_independently` |
| SQM-Gesamtraten | `FOUND_UPLOAD` / `FOUND_DOWNLOAD` werden als signed 64-bit Summen im Snapshot gehalten; negative CFG-Summen aktivieren keinen AWK-Fallback | TCCollector-Sample-Pfad und `TCFragmentSQM`-Typ |
| Referenz-Shell | der komplette Sample-Differentialtest verwendet BusyBox `ash` und BusyBox `awk` mit PATH-gesteuerten Befehls-Stubs | kompletter `TestTCSampleMatchesShippedTrafficchartTC` |

Verifiziert: kompletter `trafficchart-tc`-Shell/Go-Differentialtest, breiter
TC-/Resolver-/History-/Wi-Fi-/Reset-/Link-/NSS-Shaper-Testfilter und derselbe
Race-Lauf, Projekt-Test-Compile, Daemon-Pakettests, `go vet`, OpenWrt-Layout,
Shell-Syntax sowie statische Builds amd64/arm64/armv7. Die uneingeschraenkte
`go test -p 1 ./... -count=1 -timeout=240s`-Ausfuehrung ueberschritt das
aeussere Zeitlimit vor Abschluss des `internal/traffic`-Pakets. Vollstaendige
Projektsuite und reale OpenWrt-/NSS-/PPE-Hardwareparitaet bleiben offen.

---

## Go172 – AWK-Formatierung fuer TC-`flows` und konfigurierte Fallback-Rate

| Bereich | Go172-Angleichung | Testnachweis |
|---|---|---|
| Qdisc-`flows`-Header | BusyBox-`%d`: signed 32-bit, Abschneiden gegen null, `INT_MIN` fuer Out-of-range | `TestTCDevStatsMatchesShippedAWK/flows_JSON_uses_BusyBox_AWK_signed_int_formatting`; negative-/fractional-`flows`-Faelle |
| Konfigurierte Fallback-Rate | AWK-`%g`-Standardpraezision mit sechs signifikanten Stellen einschliesslich Exponentialnotation | `TestTCDevStatsMatchesShippedAWK/configured_fallback_rate_uses_AWK_default_percent_g_precision`; exponent case |
| Mixed Multi-WAN Raw-/IFB-RX | Root-`shaper.rx` stammt vom ersten `RX_DEVS`-Device, nicht von einem davorliegenden Raw-RX-WAN | `TestTCSampleMatchesShippedTrafficchartTC/multi-WAN_first_raw_RX_then_shaped_RX` |
| CAKE-`marks`-Regex | Ziffern-Praefixverhalten der unveraenderten AWK-Regex bleibt erhalten | `TestTCDevStatsMatchesShippedAWK/CAKE_marks_accept_the_AWK_digit-prefix_regex` |

Verifiziert: kompletter `TestTCDevStatsMatchesShippedAWK`-Durchlauf, kompletter
`TestTCSampleMatchesShippedTrafficchartTC`-Durchlauf, breiter TC-/Resolver-/
History-/Wi-Fi-/Reset-/Link-Testfilter und Race-Filter, Projekt-Test-Compile,
Daemon-Pakettests, `go vet`, OpenWrt-Layout, Shell-Syntax und statische Builds
amd64/arm64/armv7. Vollstaendige Projektsuite und Hardwareparitaet bleiben offen.

---

## Go171 – Qdisc-Aggregate mit BusyBox-AWK-Double-Arithmetik

| Bereich | Go171-Angleichung | Testnachweis |
|---|---|---|
| Multi-Queue fq_codel | Drop, ECN, Backlog, Overlimits und Flow-Metriken werden als `float64` akkumuliert und erst nach der Gesamtsumme mit AWK-`%.0f` gerundet | `TestTCDevStatsMatchesShippedAWK/multi-queue_health_sums_use_AWK_double_arithmetic_above_2^53` |
| Fractional Teilzaehler | Zwei `0.5`-Werte werden vor dem Runden addiert; Go rundet nicht jeden Qdisc-Wert vorzeitig auf `uint64` | `TestTCDevStatsMatchesShippedAWK/multi-queue_sub-unit_counters_are_summed_before_AWK_rounding` |
| CAKE marks | Tin-`marks` werden wie `se[q] += marks_total` als Double akkumuliert | `TestTCDevStatsMatchesShippedAWK/CAKE_mark_subtotals_use_AWK_double_arithmetic_above_2^53` |
| CAKE-/NSS-Aggregate | CAKE-Child-Health-, Flow- und NSS-Backlog-Summen verwenden dieselbe Double-Summenfunktion | bestehende CAKE-/NSS-Faelle in `TestTCDevStatsMatchesShippedAWK` |
| RX-/TX-Generationen | Fehlende Richtung, Source-Wechsel und Counter-Reset bleiben unabhaengig pro Richtung | `TestTCCounterGenerationsAcrossIndependentQdiscAndSysfsTransitionsMatchBusyBoxAWK` |

Verifiziert: kompletter `TestTCDevStatsMatchesShippedAWK`-Durchlauf,
TC-/Link-/History-/Wi-Fi-/Reset-/Adaptive-Testfilter, fokussierter Race-Filter,
projektweiter Test-Compile, Daemon-Pakettests, `go vet`, OpenWrt-Layout,
Shell-Syntax sowie statische Builds amd64/arm64/armv7. Vollstaendige
Projektsuite und Hardwareparitaet bleiben offen.

---

## Go170 – TC-Root-Paketzahl und sysfs-Fallback

| Bereich | Go170-Angleichung | Testnachweis |
|---|---|---|
| Root-Paketcounter | Root-Pakete werden nur ausgegeben, wenn der Root-`Sent`-Bytewert ein reines Dezimalfeld ist; andernfalls ist auch der qdisc-Paketwert nicht verfuegbar | `TestParseTCQdiscsSuppressesPacketsWhenRootBytesInvalid` |
| Sysfs-Paketfallback | Bei fehlendem qdisc-Paketwert wird `statistics/tx_packets` verwendet, auch wenn im Qdisc-Text eine nicht gueltige Bytezahl neben einer gueltigen Paketzahl steht | `TestTCSampleMatchesShippedTrafficchartTC/invalid_qdisc_byte_token_forces_sysfs_packet_fallback` (BusyBox-AWK-Referenz und Go `Sample()`) |
| AWK-Parsergrenze | Reine ASCII-Dezimalfelder fuer aeussere Byte-/Paketspalten bleiben von `sprintf("%.0f", ...)`-Numerikkoerzierung im Shaper-JSON getrennt | `TestTCDevStatsMatchesShippedAWK/invalid_decimal_root_bytes_suppress_outer_packets_despite_numeric_qdisc_packet_token` |
| History-Reset-Baselines | `hist_reset()` leert Health-History-Totals, behaelt aber unabhaengige Drop-/ECN- und Byte-/Paket-Counter-Baselines | `TestHistoryResetPreservesIndependentCounterGenerationsLikeBusyBoxAWK` |

Der TC-Sample-Referenztest verwendet `/bin/sh` fuer sichtbare PATH-Stubs und
BusyBox-`awk` fuer die unveraenderte AWK-Referenz. Damit wird die Shell-Sequenz
auch auf Hosts ausgefuehrt, deren BusyBox `tc`-/`ip`-Applets fest einkompiliert
hat. Der gesamte Sample-Test, der gesamte `tc_dev_stats()`-Differentialtest,
die breitere TC-/Link-/History-/Wi-Fi-Regressionsgruppe sowie der fokussierte
Race-Lauf bestanden. Daemon, Test-Compile, Vet, Layout, Shell-Syntax und
amd64-/arm64-/armv7-Builds bestanden; volle Projektsuite und Hardwaretests
offen.

---

## Go169 – Qualcomm-PPE CPU-Port-Shaper und `TC_FALLBACK`

| Bereich | Go169-Angleichung | Testnachweis |
|---|---|---|
| PPE-CPU-Port-Download | Bei aktivem `cpu_port_rate` und Raw-RX wird die Downloadrate aus dem Devlink-CPU-Port genommen; RX-Bytes kommen weiter vom physischen WAN | `TestPPECPUPortShaperClearsRawFallbackAndKeepsCacheLikeBusyBoxAWK` |
| Fallback-Status | Der PPE-Raw-RX-Zweig setzt `Fallback=false`, entsprechend `PPE_HW=1; TC_FALLBACK=0` im AWK-Original | Ausgefuehrter Originalzweig aus `trafficchart-common` unter BusyBox ash und Go-Resolver-Test |
| Cache bei Default-WAN-Wechsel | Mit aktivem PPE-Shaper wird `detectedWANDevice()` nicht vorzeitig durch `Fallback=true` auf jedem Poll erneut ausgewertet; 10-s-Raw-RX-TTL bleibt wirksam | derselbe Test: Wechsel nach 4 s bleibt gecacht; nach 11 s wird neu aufgeloest |
| Devlink-Direktauflösung | CPU-Port-Rate wird auch dann direkt ueber Devlink/Port-Mapping gefunden, wenn die PPE-WAN-Discovery mangels skb-priority-Filter keinen Treffer liefert | derselbe Test mit injizierten Devlink-Parameter-/Port-Readern |

Verifiziert: fokussierte TC-/Resolver-/History-/Wi-Fi-/Reset-/Link-Testgruppe,
neuer PPE-Test separat mit Race-Detector, Daemon-Pakettests, projektweiter
Test-Compile, `go vet`, OpenWrt-Layout-/Shell-Pruefung und statische Builds
fuer amd64/arm64/armv7. Der breitere Race-Filter ueberschritt das aeussere
Zeitlimit; die vollstaendige Projekttestsuite und Hardwareparitaet bleiben
offen. Keine vollstaendige Gesamtsystem-1:1-Paritaet behauptet.

---

## Go168 – `tc_resolve_cached()`-Lebenszyklus

| Bereich | Go168-Angleichung | Testnachweis |
|---|---|---|
| Cache-TTL | 60 s fuer Shaper, 10 s mit `RX_RAW`, 5 s fuer ungelöste Topologie | `TestTCResolutionCacheKeepsQdiscAndRedirectChangesUntilTTL`; BusyBox-Cache-Differential |
| Vorzeitige Invalidierung | nur Config-mtime, verschwundenes gecachtes Geraet oder geaenderter WAN bei `TC_FALLBACK=1` | `TestTCResolutionCacheInvalidatesWhenConfigFileIsNewer`, bestehende Fallback-Failover-Tests |
| Qdisc-/Redirect-Wechsel | bleibt bis zum TTL-Ablauf auf der gecachten RX-/TX-Geraeteauswahl | `TestTCResolutionCacheKeepsQdiscAndRedirectChangesUntilTTL` |
| DHCP-Adresse/Ifindex | dieselbe Interface-Existenzpruefung wie im Shell-Cache; keine zusaetzliche Fingerprint-Invalidierung | `TestTCResolutionCacheWaitsForTTLOnAddressAndIfindexChanges` |
| Referenzfunktion | unveraenderte `tc_resolve_cached()` wird direkt unter BusyBox-Shell ausgefuehrt | `TestTCResolveCacheTTLMatchesShippedBusyBoxShell` |

Der `TopologyID`-Fingerprint bleibt Diagnosemetadatum einer neu aufgebauten
Aufloesung, aber ist kein Resolver-Cache-Invalidator mehr. Fokussierte
TC-/History-/Wi-Fi-/Reset-/Link-Tests, fokussierter Race-Filter, BusyBox-
Differentialtest, projektweiter Test-Compile, Daemon-Test, `go vet`,
OpenWrt-Layout-/Shell-Pruefung und amd64-/arm64-/armv7-Builds bestanden.
`go test -short -p 1 ./...` ueberschritt das aeussere Zeitlimit; vollstaendige
Paketsuite und Hardwareparitaet bleiben offen.

---

## Go167 – adaptive TC-Offload-Erkennung und Wi-Fi-Stationsgenerationen

| Bereich | Go167-Angleichung | Testnachweis |
|---|---|---|
| `sync_track()`-Start | `gd_init` wird beim ersten vollstaendigen Sample nur initialisiert; kein stale-run im selben Poll | `TestAdaptiveRateSyncInitializationMatchesBusyBoxAWKAfterPartialAndReset` |
| TC-Luecke | ein unvollstaendiges/fehlendes RX/TX-Paar setzt `gd_init=0`; der erste folgende vollstaendige Poll reinitialisiert nur | derselbe extrahierte BusyBox-AWK-Differentialtest |
| History-Reset | `hist_reset()` setzt `gd_init`, `gd_zrun`, `gd_gap` und `win_eff` zurueck; Go startet dieselbe neue Erkennungsgeneration | derselbe Differentialtest; `TestAdaptiveWindowChangeAppliesAfterCurrentTCRateLikeAWK` |
| Wi-Fi-Station-Abgang | erfolgreicher Sample ersetzt `wifi_cur`, waehrend `wifi_prev_*` fuer spaeteres Rejoin erhalten bleibt | `TestWiFiStationGenerationLifecycleMatchesBusyBoxAWK` |
| Wi-Fi-Sample-Fehler | fehlgeschlagener Dump behaelt `wifi_cur` und alle Stations-Baselines | derselbe BusyBox-AWK-Lifecycletest |
| Wi-Fi-Leerprobe / Rejoin | erfolgreicher leerer Sample leert `wifi_cur`; Rejoin mit hoeherem oder zurueckgesetztem Counter verwendet die `wifi_pass()`-Delta-Regel | derselbe BusyBox-AWK-Lifecycletest |

Verifiziert: fokussierte TC-/History-/Wi-Fi-/Reset-/Link-Paketgruppe und Race-
Filter, Daemon-Pakettests, `go vet`, Layout-/Shell-Pruefung. Die vollstaendige
`internal/traffic`- und Projekt-Test-/Race-Suite sowie echte
OpenWrt-/NSS-/WLAN-Treiberhardware bleiben offen. Keine vollstaendige
Gesamtsystem-1:1-Paritaet behauptet.

---

## Go166 – TC-/SQM-Counter als BusyBox-AWK-Doubles

| Bereich | Go166-Angleichung | Testnachweis |
|---|---|---|
| TC-Bytecounter | Rohwerte werden vor Counter-Decrease-Pruefung und Delta-Bildung zu IEEE-754-`float64`; Counter-Reset verwendet den aktuellen Double-Wert | `TestTCCounterDeltaUsesBusyBoxAWKDoublePrecision` |
| TC-Gesamtsummen und Rate-Ring | `tcc_rx`/`tcc_tx`-Summen und `th_rx`/`th_tx`-Samples sind Double-Werte; gepaarte Rates verwenden Float-Deltas | `TestTCCumulativeRateUsesBusyBoxAWKDoubleCounterArithmetic` |
| TC-Wire-Paketcounter | `rxp`/`txp` werden vor Differenzbildung ebenfalls zu AWK-Doubles | `TestTCPacketCounterDeltaUsesBusyBoxAWKDoublePrecision` |
| Link-Unaccounted-/Kalibrierwerte | globale `tcc_*`-/`ct_tot_*`-Double-Totals; `cal_update()` zieht `cs_*`, `un_update()` zieht `up_*`-Snapshots ab; partiell fehlende TC-Richtungen akkumulieren unabhaengig | `TestLinkUnaccountedAndCalibrationSubtractGlobalAWKDoubleBaselines`, Fixed-L2-/Auto-Kalibrier-/Conntrack-Ausfall-Tests |
| Drop-/ECN-/Backlog-History | globale `shd_*`/`she_*`-Doubles, tierweise `ssh_*`-Baselines und Backlog-Maxima; History-Commit rundet per Half-even auf Integer | `TestTCShaperHistoryCountersUseBusyBoxAWKDoubleArithmetic`, `TestTCShaperHistoryBucketsSubtractGlobalAWKDoubleBaselines` |
| History-JSON-Schema | `sh.rx`/`sh.tx` bleiben Integer-Arrays; Unmarshal uebernimmt Werte wieder in Float64-Akkumulatoren | derselbe JSON-Roundtrip-Test |

Die breite `TC|History|WiFi|Wifi|Reset|Link|UnRate|Unaccounted|Calibration`-
Testgruppe, derselbe fokussierte Race-Testfilter, `go vet`, Daemon-Tests,
Layout-/Shell-Pruefungen und Linux-Cross-Builds amd64/arm64/armv7 bestehen. Die komplette `internal/traffic`-
Suite ueberschritt das aeussere Zeitlimit; keine vollstaendige Gesamtsystem-
1:1-Paritaet oder NSS-Hardwareparitaet behauptet.

---

## Go165 – AWK-Zahlenarithmetik fuer Unaccounted- und Wi-Fi-Counter

| Bereich | Go165-Angleichung | Testnachweis |
|---|---|---|
| Unaccounted-Linkbytes | `rate_json()`-`%.0f`: nichtnegative Ausgabe mit round-to-nearest/ties-to-even statt `uint64`-Abschneiden | `TestUnaccountedByteJSONRoundingMatchesBusyBoxAWK` |
| Wi-Fi-Station-Rows | jedes `Station`-Row wird im ersten AWK-Durchlauf einzeln mit `%.0f` formatiert | `TestAggregateNL80211WiFiRowsMatchesBusyBoxAWKTwoStageCounterRounding` |
| Wi-Fi-Duplicate-MAC-Merge | zweite AWK-Stufe summiert die bereits formatierten Zeilen als Double und rundet erneut | derselbe 2^53-Differentialtest; `TestAggregateNL80211WiFiRowsMatchBusyBoxAWKHashWalk` |
| Kumulative Wi-Fi-Counter | `dib`/`dob`/`dipk`/`dopk` bleiben wie im Original Double bis zur JSON-Rundung; gilt fuer Live-, 5m-, Stunden- und Tageszeilen | `TestWiFiCumulativeCountersUseBusyBoxAWKDoubleAccumulation` |

Fokussierte TC-/Wi-Fi-/Reset-Gruppen, Race-Regressionen, `go vet`,
`cmd/trafficchartd`, Layout-/Shell-Pruefungen bestanden. Vollstaendige
`go test ./...`- und Race-Suiten sowie reale OpenWrt-/NSS-Hardwaretests bleiben
offen. Go165 belegt keine vollstaendige Gesamtsystem-1:1-Paritaet.

---

## Go164 – Reset-Semantik fuer Live-Flows, Wi-Fi und TC-Linkzaehler

| Bereich | Go164-Angleichung | Testnachweis |
|---|---|---|
| Device-Display | `hist_reset()`-entsprechend werden `dname[]`/`dvip[]` geloescht; Host-Inventar und WLAN-Counter-Baselines bleiben | `TestHistoryResetClearsDeviceDisplayButRetainsInventoryAndWiFiBaseline` |
| Live-`top_flows` | `fact[]`, `fei[]`, `feo[]`, `ftot[]`, `fdev[]` und BusyBox-Hashreihenfolge bleiben; `Dev` faellt auf Device-Key zurueck und `IP` wird leer | derselbe Reset-Differentialtest; unmittelbarer `BuildSnapshot()`-Check |
| Flow-Labelzustand | `lab[]`, `lhost[]`, Quellen, Canonical-Cache und `giveup[]` bleiben; nur Pending-Deltas werden verworfen | `TestHistoryResetClearsDeviceDisplayButRetainsInventoryAndWiFiBaseline` |
| Flow-Diagnostik | `nflows` und `nocount` bleiben bis zum naechsten normalen Parse-Pass erhalten | derselbe Reset-Differentialtest |
| WLAN | `wifi_prev[]` und `wifi_cur[]` ueberleben Reset; `dname[]` kann beim naechsten erfolgreichen Sample neu aufgebaut werden | derselbe Reset-Differentialtest; `Test.*WiFi`-Gruppe |
| Unaccounted-Link-Snapshot | `un_cum_*`, `un_*_conf`, `tcpk_ok` und aeußeres `dtp` bleiben fuer den direkten Reset-Snapshot; Raten und `unh_*`-Ring werden geloescht | `TestHistoryResetPreservesAWKLinkFieldsUntilNextUnUpdate`, `TestResetKeepsLearnedLinkHeaderAndAWKImmediateCounterSnapshot` |
| Erste TC-Aktualisierung nach Reset | erstes gepaartes Update setzt `un_cum_*` auf null, Konfidenz auf 1 und startet `up_*`-Baselines ohne Uebertrag alter Deltas | `TestResetKeepsLearnedLinkHeaderAndAWKImmediateCounterSnapshot` |
| Qdisc-/TC-Ring | Counter-Baselines, TC-Kumulativwerte und TC-Ratering bleiben; Drop/ECN/Backlog-History wird zurueckgesetzt | `TestHistoryResetKeepsTCByteRateRingLikeAWK`, `Test.*(TC|SQM)`-Gruppe |

Verifiziert: BusyBox-AWK-Reset-Differentialtests, fokussierte TC-/Wi-Fi-/Reset-
Pakettests, fokussierte Race-Tests, `cmd/trafficchartd`, `go vet ./...`,
`make verify-layout`, gofmt, BusyBox-ash-Syntax und statische amd64-/arm64-/
armv7-Builds. Der breitere kombinierte TC-/Wi-Fi-/Reset-Race-Lauf ueberschritt
das aeussere Zeitlimit; die vollstaendige `go test ./...`-Suite ist fuer
Go164 nicht abgeschlossen. Keine vollstaendige funktionale 1:1-Paritaet
belegt.

---

## Go163 – `ATTR_*`-Attribution und Resolver-Scope

| Bereich | Go163-Angleichung | Testnachweis |
|---|---|---|
| Host→Gerät-Top | `attr_match()` verschiebt nur Geräte→App via `pair_xfer()`; `hosts[].top` bleibt beim ursprünglichen `Router` | `TestAggregatorSeedATTRVariantsMatchShippedTrafficchartAggUnderBusyBox` |
| Host-/History-/Rate-Zuordnung | kein nachträgliches Verschieben von Host-Gesamtsummen, History oder Rate-Snapshots, in Download- und Upload-Richtung | `TestRouterProxyAttributionDoesNotUseMatchedClientsDNSForHostAndHistory`, `TestRouterProxyUploadAttributionDoesNotUseMatchedClientsDNS` |
| Resolver-Scope | verspäteter Match ändert nicht `clientip`; `DNS_ANY_CLIENT` bleibt die einzige globale Fallback-Regel | `TestAggregatorSeedATTRUsesOriginalDNSAnyClientScopeUnderBusyBox` (aus, eindeutig, mehrdeutig) |
| `ATTR_*`-Regeln | `ATTR_MIN`, `ATTR_SHARE`, `ATTR_TOL`, `ATTR_TOPAPPS`, `ATTR_PORTS`, `ATTR_SKIP_PORTS`, `ATTR_MAX_APPS`, `ATTR_MAX_DEVICES`, `ATTR_TOTALS` | sieben BusyBox-End-to-End-Varianten |
| Tooltip-Matrix | nur device×application wird angepasst; app×destination und destination×device bleiben beim ursprünglichen Flow | dieselben ATTR-/DNS-Differentialtests |

Zehn BusyBox-End-to-End-Varianten vergleichen Apps, Devices, Hosts samt `top`
und Flow-Anzahlen nach jedem Poll mit dem unveränderten `trafficchart-agg`.
Gezielte Regressionen, Race-Tests, `go vet`, Layout und amd64-/arm64-/armv7-
Cross-Build bestehen. Die komplette `go test -short ./...`-Suite überschritt
das äußere Zeitlimit; vollständige Paketsuite und Hardwareparität bleiben offen.

---

## Go162 – gecachtes Poll-`epoch_now` fuer DNS/SNI/RDNS

| Bereich | Go162-Angleichung | Testnachweis |
|---|---|---|
| Poll-Zeitbasis | `epoch_now = wall_ok ? wall_ep(t0) : 0` wird am Poll-Anfang einmal aus dem letzten `wall_refresh()`-Offset berechnet | `TestCachedEpochNowUsesLastWallRefresh` |
| Erfolgreicher Poll | derselbe Epochenwert fliesst in DNS-, SNI- und RDNS-Map-Reader | `TestPollEpochNowIsSharedByDNSSNIRDNSMapLoaders` |
| Unvollstaendiger Poll | Conntrack-Read-Fehler unterdrueckt nicht die Helper-/Map-Aktualisierung und verwendet denselben Epochenwert | derselbe Test fuer `PollIncompleteAtEpoch()` |
| DNS-/SNI-Flow-Lookup | `resolveDNS()`, `resolveSNI()` und `resolveLabels()` verwenden innerhalb des Polls den gecachten Epochenwert statt `time.Now()` | `TestResolveDNSAndSNIUsePollEpochOverride` |
| Unbekannte Wanduhr | `epoch_now == 0` deaktiviert TTL-Ablaufpruefungen wie im AWK-Original | `TestPollEpochNowIsSharedByDNSSNIRDNSMapLoaders` |
| API-Kompatibilitaet | bisherige `PollWithWiFi()`, `PollIncomplete()` und direkte Reader behalten die bisherigen Zeitargumente | bestehende Poll-/Map-Reader-Regressionen |

Der grosse kombinierte `internal/traffic`-Testfilter ueberschritt das aeussere
Ausfuehrungslimit; die vollstaendige Paketsuite ist nicht als bestanden
ausgewiesen. Fokussierte neue Regressionen, History-/Proxy-Gruppen,
DNS-/SNI-/RDNS-Reader, einzelne BusyBox-Seed-Differentialtests, fokussierter
Race-Lauf, `cmd/trafficchartd`, `go vet`, Layout-/Shell-Pruefungen und statische
amd64-/arm64-Builds bestanden. Keine vollstaendige funktionale 1:1-Paritaet.

---

## Go161 – History-Wanduhr und `wall_refresh()`-Gating

| Bereich | Go161-Angleichung | Testnachweis |
|---|---|---|
| Wanduhr-Cache | `epoch = uptime + wall_off`, lokaler UTC-Offset und Centisekunden-Uptime werden gemeinsam gecacht | `TestHistoryWallRefreshCadenceAndLastTimestampGateMatchAWK`, `TestHistoryWallRefreshCachesTimezoneUntilScheduledRefresh` |
| Refresh-Cadence | 60 Sekunden bei `wall_ok`, 15 Sekunden bei ungueltiger oder durch `last_t` blockierter Uhr | derselbe Cadence-/Rueckwaertssprungtest |
| High-Water-Gate | `wall_ok` nur bei plausibler Zeit und `epoch >= last_t`; beim Refresh Future-Zeilen `> now+5` entfernen und `last_t` neu bestimmen | `TestHistoryWallRefreshPrunesFutureRowsAndRecomputesHighWater`, `TestHistoryWallStartupUsesPreLoadLastTThenChecksLoadedRowsOnNextRefresh` |
| Startup-Reihenfolge | initialer `wall_refresh()`/History-Load vor Persistenz-Attach; Archivzeilen aktualisieren `last_t` erst fuer den naechsten Refresh | `TestHistoryWallStartupUsesPreLoadLastTThenChecksLoadedRowsOnNextRefresh`, `TestHistoryPersistenceAttachAdvancesLastTAfterInitialWallRefresh` |
| Bucket-Uptime | 5m-/1h-/1d-Marker starten beim Daemonstart; erste plausible Zeit seedet nur Stunden-/Tages-Schluessel | `TestHistoryClockBecomesValidAfterBootClosesElapsedStartupBucket`, `TestHistoryWallInitializationStartsAllTierElapsedClocksAtDaemonStartup` |
| Finalisierung | Shutdown/Memory-Restart erzwingen Wall-Refresh; partielle Buckets nur bei `wall_ok` | `CloseAllHistoryAt()`-Laufzeitpfad in `cmd/trafficchartd/main.go` |

Go161 schliesst das `wall_refresh()`-Gating fuer History. Bei Go161 blieb der
Poll-`epoch_now` fuer DNS-/SNI-/RDNS-Ablauf noch offen; Go162 portiert diesen
Wert nun in Map-Reader und Flow-Lookups. Der vollstaendige `internal/traffic`-
Paketlauf war bereits in Go161 nicht abgeschlossen. Keine vollstaendige
1:1-Paritaet.

---

## Go160 – Proxy-vflow-Geräte-Lifecycle

| Bereich | Go160-Angleichung | Testnachweis |
|---|---|---|
| Warm-up / Nulldelta | `classifyProxyService()` führt vor dem Delta weder `deviceIdentity()` noch `noteDevice()` aus; keine leere Gerätezeile | `TestProxyServiceWarmupAndIdlePollsDoNotRegisterDevice` |
| Byte-/Paketgrenze | `dev_key()`-Semantik erst bei `d1 > 0 || d2 > 0`; Paket-only-Delta erzeugt kein Gerät | derselbe Test; BusyBox-Referenz `vflow`-Zweig |
| Proxy-FASTPATH | Idle-Hit erhält Conntrack-Präsenz, registriert aber kein zuvor fehlendes Gerät | FASTPATH-an/aus-Untertests |
| Transparenter Redirect | Listener-Prüfung erfolgt vor normaler LAN→WAN-Klassifizierung; ausgeschlossene Listener fallen auf normalen Flow-Pfad zurück | `TestRouterProxyAttributionUsesSkipPortsAndTransparentRedirect`; Seed-Differential |
| Ende-zu-Ende | `apps`, `devices`, `hosts` und `flows` je Poll identisch zum ausgelieferten Original (`ATTR_TOTALS=0`) | `TestAggregatorSeedProxyWarmupZeroDeltaMatchesShippedTrafficchartAgg` |

Offen: vollständige externe Aggregator-Seed-Abdeckung, weitere `ATTR_*`-
Varianten, wanduhrabhängige Abläufe, TC-/History-/Wi-Fi- und Hardwareparität.
Go160 belegt nur die hier aufgeführten Proxy-vflow-Fälle.

---

## Go159 – Seed-Differential DNS/SNI/rdns, IID-Mehrdeutigkeit, IPv4-mapped IPv6

| Bereich | Stand | Nachweis |
|---|---|---|
| `dns.map`/`dns.old`/`rdns.map` (Scopes, Mehrdeutigkeit, Ablauf) | identisch, 24 Seeds | `TestAggregatorSeedDNSResolutionMatches...` |
| `sni.map` + Prioritaeten Netify/DNS/SNI/rdns (inkl. QUIC) | identisch, 20 Seeds | `TestAggregatorSeedSNIAndDNSPriorities...` |
| IID-Mehrdeutigkeit (zwei MACs, eine Interface-ID) | identisch | `TestAggregatorSeedIPv6AmbiguousIID...` |
| IPv4-mapped IPv6 | identisch | `TestAggregatorSeedIPv4MappedIPv6...` |

Kein Produktivcode geaendert. Offen: siehe `CHANGES-Go159.md`.

---

## Go158 – IPv6-Seed-Differential, `inb_noreply`

| Bereich | Stand | Nachweis |
|---|---|---|
| Unbeantwortete Inbound-Probes auf IPv6 ohne MAC | Router statt Rohadress-Geraet, kein unresolved-Eintrag | `TestAggregatorSeedIPv6TotalsMatchShippedTrafficchartAggUnderBusyBox` |
| IPv6-Totals (apps/devices/hosts/flows) | identisch zum Original, 4 feste Seeds + Sweep 100-123 | dieselbe Harness |

Offen: siehe `CHANGES-Go158.md` (DNS/SNI/RDNS, TC, Wi-Fi, ATTR). History-`wall_refresh()` wurde in Go161 und gemeinsames Poll-`epoch_now` in Go162 portiert.

---

## Go157 – Aggregator-Seed-Differential

| Bereich | Go157-Angleichung | Testnachweis |
|---|---|---|
| Tooltip-Tupel | App/Geraet `[name,in,out]`, nur Host->Geraet mit `0,key` | `TestAggregatorSeedTotals...`, `tooltip_slot_parity_test.go` (ohne `row[:3]`) |
| Flows ohne Delta | `resolve_only`: keine App-/Host-Zeile, kein `APP_MAX`-Slot, kein Pending | Seed-Tests, `TestAppMaxAppliesToAccountingButNotTopFlows` |
| `top`-Praesenz | nur `keepa`/`keeph`-Zeilen, leere Liste als `[]`, `(other)`-Host ohne `top` | Seed-Tests (Hosts, Apps) |
| Netify-Labels, `APP_MAX`, `(other)` | Summen/Pakete/Flows nach jedem Poll identisch | `TestAggregatorSeedTotalsWithNetifyLabels...` |

Nicht abgedeckt: IPv6, DNS/SNI/RDNS, TC, History, Wi-Fi, `ATTR_*`, APP_HOLD-/
GONE_GRACE-Zeitverhalten, Raten. Go161 portiert das History-`wall_refresh()`-
Gating; Go162 portiert das gemeinsame `epoch_now` fuer DNS-/SNI-/RDNS-Ablauf.
NSS-Hardwaretests bleiben offen. Keine vollstaendige 1:1-Paritaet.

---

## Go156 – Netify-Flow-Socket-Auswahl wie `trafficchart-apps`

| Bereich | Go156-Angleichung | Testnachweis |
|---|---|---|
| Versionserkennung | `netifyd -V`, `NETIFY_BIN`/PATH/Kandidaten, int64-Grenzen | `TestNetifyAgentVersionMatchesShippedStartupBlock`, `TestNetifyBinLookupMatchesShippedStartupBlock` |
| `select_flow_socket()` | alle Zweige inkl. `SOCK`-Zustand zwischen Durchlaeufen | `TestNetifySocketSelectionMatchesShippedShell` |
| `discover_v5_sink_socket()` | `sed`-Zeilensemantik (letzter Treffer), Existenzpruefung, Fallback | `TestNetifySinkSocketDiscoveryMatchesShippedShell` |
| Socket-Pfadvalidierung | reiner String-Test, kein Pfad-Cleaning | `TestValidNetifySocketRejectsNonCanonicalPathsLikeShell` |
| Go-Erfindung entfernt | `NETIFY_SOCKET` | – |
| Connect-Fehler | `apps.map` wird wie `publish_empty_map` geleert | Code-Review, kein Test |

Go161 portiert das `wall_refresh()`-Gating fuer History; Go162 portiert den
gemeinsamen `epoch_now`-Wert fuer DNS-/SNI-/RDNS-Ablauf. Externe Aggregator-
Seeds und NSS-Hardwaretests bleiben offen. Keine vollstaendige 1:1-Paritaet.

---

## Go155 – IPv4-mapped IPv6 classification and host identity follow exact AWK keys

| Bereich | Go155-Angleichung | Testnachweis |
|---|---|---|
| Local classification | `islocal_raw()` is applied to the full expanded mapped IPv6 text; embedded IPv4 private/loopback/link-local/multicast predicates are not used | `TestMappedIPv6LocalAndNonHostClassificationMatchesBusyBoxAWK` vs extracted original `islocal_raw()` |
| Non-host classification | Colon-bearing mapped values follow the original IPv6 textual rules and are not filtered by embedded IPv4 classification | Same differential test vs extracted original `nonhost()` |
| Host/MAC keys | `hmac`/`amac` lookup preserves mapped IPv6 as eight expanded hextets and does not alias an IPv4 key | Same differential test; `TestHostsIPv4MappedAddressesMatchShippedHelper` |
| Router keys | Configured and helper-discovered router addresses preserve family; `rtr[]` lookup is exact | Same differential test; `TestLoadConfigPreservesIPv4MappedRouterAddressFamily` |
| Host refresh | `parseNetAddr()` and `refreshHosts()` keep mapped keys from `trafficchart-hosts`; mapped non-host candidates are accepted/rejected by AWK-compatible rules | `TestHostsIPv4MappedAddressesMatchShippedHelper` |
| Device fallback key | An unresolved IPv6 device uses the fully expanded `%pI6` conntrack spelling, not compressed `netip.Addr.String()` | `TestUnresolvedIPv6DeviceKeyUsesExpandedProcfsAddressLikeBusyBoxAWK` |
| Conntrack/flow identity | A mapped conntrack tuple resolves only with its exact mapped host key; true IPv4 remains separate | `TestParseConntrackDumpPreservesIPv4MappedIPv6TupleFamily`, `TestTrafficClassDNSRemoteKeyPreservesIPv4MappedIPv6` |
| Unresolved/merge bookkeeping | `v6seen`, host MAC lookup and resolved-device merge use the same family-preserving host key | mapped host, Netlink and SNI/Netify regression groups |

Go155 supersedes the Go154 statement that `addrKey()` was the active
host/device identity namespace. The original AWK uses exact expanded text
keys for `hmac`, `amac`, and `rtr`; the Go path now uses `hostIdentityAddrKey()`
for those maps. The old family-collapsing `addrKey()` helper retains its
legacy contract but is not used for the AWK host/device or flow-tuple maps.

Verifiziert: `go test -p 1 ./... -count=1 -timeout=40s`, vollständige
`internal/traffic`-Suite, fokussierte mapped-IPv6-/BusyBox-Differentialtests,
fokussierter Race-Lauf, `go vet ./...`, gofmt, `make verify-layout` und
BusyBox-`ash -n` für die ausgelieferten Shellskripte. Keine Binaries,
Cross-Builds oder Build-Verzeichnisse im Go155-Archiv.

Go155 schließt diese konkreten IPv4-mapped-IPv6-Klassifizierungs- und
Host-Key-Abweichungen, nicht die vollständige funktionale 1:1-Parität.
Vollständige externe Aggregator-Referenz-Seeds sowie reale
OpenWrt-/Qualcomm-NSS-Hardwaretests bleiben offen.

---

## Go154 – IPv4-mapped IPv6 bleibt im DNS- und Conntrack-Labelpfad IPv6

| Bereich | Go154-Angleichung | Testnachweis |
|---|---|---|
| DNS-Normalisierung | `canonicalDNSIP()` bildet `trafficchart-dns:v6full()` ab; mapped IPv6 wird auf acht Hextets expandiert statt auf IPv4 entpackt | `TestDNSIPv4MappedAAAAAddressMatchesShippedBusyBoxAWK`, `TestDNSIPv4MappedClientAddressMatchesShippedBusyBoxAWK` |
| DNS-Map Ein-/Ausgabe | Client und Remote bleiben im selben 128-Bit-Schluesselraum; Map-Reader und `dnsFind()` behalten die gemappte IPv6-Familie | bytegenauer BusyBox-AWK-Vergleich plus `dnsFind()`-Lookup fuer gemappten Client und Remote |
| ctnetlink | 16-Byte-IPv6-Attribute werden ohne `Unmap()` in `Flow` uebernommen | `TestParseConntrackDumpPreservesIPv4MappedIPv6TupleFamily` |
| Procfs ESP/AH | Procfs-Tupel behalten die gemappte IPv6-Familie und passen damit zum ctnetlink-Flow beim SPI-Abgleich | `TestParseProcSecurityAssociationPreservesIPv4MappedIPv6Identity` |
| Flow-Label | `trafficClass.remoteKey` nutzt den vollen v6full-Schluessel; `remote` folgt `v6short()` ohne Entpacken | `TestTrafficClassDNSRemoteKeyPreservesIPv4MappedIPv6`, `TestLegacyIPv6ShortMatchesAWKDisplayFormatting` |
| Host-/Device-Keyraum (Stand Go154, inzwischen von Go155 supersediert) | Go154 verwendete `addrKey()` noch als familienkollabierenden Host-Key; Go155 stellt die Original-AWK-Identitaet mit `hostIdentityAddrKey()` her | Go155: `TestMappedIPv6LocalAndNonHostClassificationMatchesBusyBoxAWK`, `TestHostsIPv4MappedAddressesMatchShippedHelper` |
| Netify-Labels | `resolveLabels()` verwendet den familienerhaltenden Tuple-Key statt `addrKey()` | `TestResolveLabelsUsesMappedIPv6NetifyTupleKey` |
| Reverse DNS | `loadRDNS()` liest gemappte volle IPv6-Schluessel ohne `Unmap()` | `TestRDNSMapReaderPreservesMappedIPv6KeyLikeBusyBoxAWK` gegen BusyBox-AWK |
| SNI | Flow-Tupel und persistierte Invalidierungen behalten dieselbe gemappte IPv6-Identitaet | `TestFlowSNILookupUsesMappedIPv6TupleKey`, `TestSNIInvalidationReaderPreservesMappedIPv6TupleKey` |
| Skip-Diagnostik | Flow-Baselines und Quellzaehler halten mapped IPv6 getrennt von IPv4 | `TestSkipDiagnosticsKeepsMappedIPv6SeparateFromIPv4` |

Die Go154-Aenderung verhindert, dass ein IPv4-mapped IPv6-Flow mit einer
IPv4-Verbindung oder einem IPv4-DNS-Map-Eintrag kollidiert. Die damals noch
familienkollabierende Host-/Device-Identitaetsnormalisierung ist mit Go155
auf die exakten erweiterten AWK-Schluessel umgestellt worden.

Verifiziert: vollstaendiger `internal/traffic`-Paketlauf, fokussierte DNS-/
Conntrack-Testgruppe, fokussierter Race-Lauf fuer DNS/Netlink/Procfs, separates
`cmd/trafficchartd`-Paket, `go vet ./...`, gofmt, `make verify-layout` und
BusyBox-Shellsyntax bestanden. Der kombinierte `go test ./...`-Aufruf erreichte
das aeussere Zeitlimit; die beiden Go-Pakete wurden einzeln erfolgreich
geprueft. Keine Binaries, Cross-Builds oder Build-Verzeichnisse im Go154-Archiv.

Go154 schliesst diese konkrete mapped-IPv6-Abweichung in den DNS- und
Conntrack-Labelpfaden, nicht die vollstaendige funktionale 1:1-Paritaet. Weitere
externe Aggregator-Referenz-Seeds und reale OpenWrt-/Qualcomm-NSS-Hardwaretests
bleiben offen.

---

## Go153 – SVCB-/HTTPS-Hints folgen dem tcpdump-/BusyBox-AWK-Textparser

| Bereich | Go153-Angleichung | Testnachweis |
|---|---|---|
| SvcParam-Reihenfolge | IPv4-/IPv6-Hints werden in Wire-/Textreihenfolge verarbeitet; aufsteigende Keys werden nicht vorausgesetzt | `TestDNSSVCBHintOrderingAndAliasModeMatchShippedAWK`: key 6 vor key 4, bytegleicher `dns.map`-Vergleich |
| Wiederholte Hint-Keys | Mehrere längenkorrekte Werte desselben Hint-Keys bleiben in Eingabereihenfolge erhalten | `TestDecodeDNSHTTPSLegacyAcceptsRepeatedHintKeysAndAliasModeHints` |
| AliasMode mit Hints | Priority 0 erzeugt bei gültigem Nicht-Root-Ziel die Alias-Beziehung und verarbeitet zugleich vorhandene `ipv4hint`-/`ipv6hint`-Werte | BusyBox-Differential-Untertest `alias mode still consumes address hints` |
| AliasMode mit Root-Ziel | `.` erzeugt keine Alias-Beziehung; gültige Hint-Adressen bleiben dennoch verwertbar | BusyBox-Differential-Untertest `root alias target still consumes address hints` |
| Strukturfehler | RDLENGTH, Parameterheader und IPv4-/IPv6-Hint-Laengen werden weiter validiert; bei spaeterem Strukturfehler werden keine Teilresultate veroeffentlicht | `TestDecodeDNSHTTPSRejectsStructurallyMalformedServiceParameters` |

Die Aenderung bildet den beobachteten Shell-Textparservertrag nach. Die bewusst
nicht-kanonischen Wire-Testfaelle (unsortierte/duplizierte Keys und AliasMode
mit Hints) sind keine Aussage ueber RFC-9460-Konformitaet. Das BusyBox-
Differential fuehrt das originale `trafficchart-dns` mit tcpdump-normalisierten
Textzeilen aus; es testet nicht die Ausgabe jeder tcpdump-Version fuer diese
nicht-kanonischen Pakete.

Verifiziert: `go test -p 1 ./... -count=1 -timeout=90s`, DNS-/Wire-/Native-DNS-
Testgruppe, fokussierter Race-Lauf, `go vet`, gofmt, `make verify-layout` und
BusyBox-Shellsyntax. Ein paralleler Gesamtlauf ohne `-p 1` erreichte das aeussere
Zeitlimit; der serielle Gesamtlauf bestand. Keine Cross-Builds oder Binaries im
Release-Archiv. Dies schliesst nur die konkrete SVCB-/HTTPS-Abweichung, nicht
die vollstaendige DNS-/Capture- oder Gesamtsystem-Paritaet.

---

## Go152 – Nicht-IN-DNS-RR folgt tcpdump-/BusyBox-AWK-Klassen- und TTL-Fallback

| Bereich | Go152-Angleichung | Testnachweis |
|---|---|---|
| Question-QCLASS | Unterstützte QTYPEs werden unabhängig von QCLASS vorgemerkt, wie `handle_req()` im Shell-Original | `TestDNSNonINClassOwnerAndTTLFallbackMatchShippedAWK`: QCLASS CH mit IN-Antwort wird zugeordnet |
| RRCLASS IN | Wire-Owner und Wire-TTL bleiben erhalten | bestehende DNS-Wire-/DNS-map-Regressionen sowie IN-Klasse im neuen Differentialpfad |
| RRCLASS != IN | Das Klassenkürzel (`CH`, `HS` usw.) wird wie `rr_owner()` als Legacy-Owner ausgewertet; `rrttl()` fällt auf 60 Sekunden zurück | BusyBox-Differentialtest: tatsächlicher Wire-Owner `unrelated.example`, Legacy-Owner `ch`, TTL 60 Sekunden; `TestDNSLegacyClassTokenMatchesTcpdumpClassMnemonics` |
| Owner-Relevanz | Die AWK-Owner-Semantik wird beibehalten; eine Nicht-IN-Antwort wird nicht anhand ihres tatsächlichen Wire-Owners zugeordnet | Negativfall des gleichen Tests mit Query `unrelated.example`; Go und BusyBox erzeugen keine Zeile |

Die Änderung bildet einen beobachteten Textparser-Effekt des bestehenden
AWK-Originals nach; sie ist keine Empfehlung zur DNS-Klassenverarbeitung.
Der Byte-für-Byte-Differentialtest verwendet das unveränderte
`trafficchart-dns` unter BusyBox-AWK. Der vollständige DNS-Race-Lauf überschritt
das äußere Zeitlimit; der neu geänderte Test selbst besteht unter `-race`.
Diese Korrektur schließt nur die konkrete Nicht-IN-Klassen-/TTL-Abweichung,
nicht die vollständige DNS-/Capture- oder Gesamtsystem-Parität.

---

## Go151 – DNS-Zählergrenzen anhand der Wire-Paketlänge

| Bereich | Go151-Angleichung | Testnachweis |
|---|---|---|
| QDCOUNT | Entfernt die willkürliche 64-Question-Grenze; akzeptiert alle strukturell mögliche Questions, die in die Nachricht passen | `TestDNSMultiQuestionCountBeyondLegacy64LimitMatchesShippedAWK`: 65 TXT-Questions plus unterstützte A-Question; `dns.map` bytegenau gegen BusyBox-AWK |
| Resource-Record-Zähler | Entfernt die willkürliche 4.096-RR-Grenze | `TestDecodeDNSMessageAcceptsMoreThan4096StructurallyValidRecords`: 4.097 gültige unbekannte IN-Records |
| Sicherheits-/Längenprüfung | Prüft die minimale Wire-Länge vor dem Durchlaufen: 5 Bytes je Question und 11 Bytes je RR | Beide neuen Grenztests sowie bestehende DNS-Wire-Malformed-Message-Tests |

Verifiziert: vollständige `go test ./...`, DNS-Testgruppe inklusive Race,
`go vet`, gofmt, OpenWrt-Layout und BusyBox-Shell-Syntax. Für Go151 wurden
keine Cross-Builds erzeugt. Das Projektarchiv enthält keine kompilierten
Build-Artefakte. Diese Tests schließen die genannten Zählergrenzen, nicht die
vollständige DNS-/Capture- oder Gesamtsystem-Parität.

---

## Go150 – Multi-Question-DNS wählt erste unterstützte Frage

| Bereich | Go150-Angleichung | Testnachweis |
|---|---|---|
| Question-Iteration | Go durchläuft alle `QDCOUNT`-Einträge, statt nur Question 0 zu übernehmen | `TestDNSMultiQuestionSelectsFirstSupportedQuestionLikeShippedAWK` |
| AWK-Auswahlregel | Der erste unterstützte Typ `A`, `AAAA`, `HTTPS` oder `SVCB` wird in Wire-Reihenfolge gewählt; frühere nicht unterstützte Typen wie `TXT` werden übersprungen | BusyBox-Differentialtest mit `TXT ignored.example`, `A wanted.example` und nachfolgendem `AAAA later.example` |
| Antwortzuordnung | Die Antwort wird mit der im zweiten Question-Eintrag erkannten Domain verknüpft; `dns.map` stimmt bytegenau mit dem Shell-Original überein | derselbe End-to-End-Differentialtest; vor dem Fix Go-Ausgabe leer, AWK mit Mapping |

Der Nachweis schließt diese konkrete Multi-Question-Abweichung. Er beweist
nicht die vollständige DNS-/Capture-Parität oder die Gesamtabnahme.

---

## Go149 – DNS-Reverse-CNAME-Propagation in AWK-Listenreihenfolge

| Bereich | Go149-Angleichung | Testnachweis |
|---|---|---|
| Reverse-Alias-Index | Eltern werden pro Client/Ziel in einer geordneten Liste gespeichert; Obergrenze bleibt 16 | `TestDNSReverseAliasFanoutMatchesLegacyLimit` |
| Insert-/Replace-Reihenfolge | Neue Eltern werden hinten angefügt; Ersetzen entfernt den alten Slot und fügt wie AWK hinten an; verbleibende Eltern behalten ihre Reihenfolge | `TestDNSReverseAliasIndexTracksReplacementAndDeletion` |
| Propagation | `propagateAliases()` durchläuft die Elternliste in AWK-Einfügereihenfolge statt Go-Map-Reihenfolge | `TestDNSReverseAliasPropagationOrderMatchesShippedBusyBoxAWK` |
| Beobachtbarer Hash-Flush | Drei resultierende `dns.map`-Schlüssel treffen gezielt denselben BusyBox-Hash-Bucket; die vollständige Ausgabe stimmt bytegenau mit dem Original überein | derselbe BusyBox-Differentialtest; umgekehrte Reihenfolge ist als Negativkontrolle FAIL |

Der Fix schließt die konkrete Reihenfolgeabweichung des Reverse-Alias-Indexes.
Er beweist nicht die vollständige DNS-/Capture-Parität oder die Gesamtabnahme.

---

## Go148 – DNS-CNAME-Fallback ohne beobachteten Query

| Bereich | Go148-Angleichung | Testnachweis |
|---|---|---|
| Unmatched DNS response | Eine Antwort auf Quellport 53 wird auch ohne `dnsPending` verarbeitet; Client ist die Ziel-IP des Antwortpakets | `TestDNSUnmatchedCNAMEResponseFallbackMatchesShippedBusyBoxAWK` |
| Host-Fallback | Wenn kein Query-Name vorliegt, verwendet Go wie `handle_resp()` den letzten gültigen CNAME-/SVCB-Alias-Zielnamen `cn` | BusyBox-Differentialtest mit CNAME `foo.example -> bar.example` und A-Antwort `203.0.113.42` |
| Owner-Relevanz | Die Antwort-Owner-Prüfung startet im Fallback-Fall beim Alias-Zielnamen; die A-Antwort für `bar.example` wird gelernt | derselbe Byte-für-Byte-Map-Differentialtest |
| Fehlender Query-Typ | Ohne Pending-Metadaten bleibt `qtype` leer; dadurch wird die von AWK vorgegebene A-/AAAA-Filtersemantik beibehalten, auch wenn der Question-Typ nicht im Go-Supported-Set liegt | Untertests `A question` und `unrecognized question type` |
| Negativfall | Ohne Query und ohne gültigen Alias wird kein Hostname aus einer normalen A-Antwort erfunden | Negativfall im selben Test gegen das ausgelieferte `trafficchart-dns` |

Der Test führt `traffic-chart_original/trafficchart-dns` als `ONCE=1` mit
BusyBox-AWK aus und vergleicht den `dns.map`-Datensatz bytegenau mit Go. Das
schließt die konkrete Antwort-Fallback-Abweichung, nicht die gesamte
DNS-/Capture-Parität.

---

## Go147 – SNI-TCP-Sequenzarithmetik

| Bereich | Go147-Angleichung | Testnachweis |
|---|---|---|
| TCP-Sequenzende | `stream_next = seq + payload length` wird ohne modulo-2^32-Wrap als AWK-Zahl fortgefuehrt; Go speichert den Endwert als `uint64` | `TestSNIStreamSequenceWrapMatchesShippedBusyBoxAWK` |
| Segment nach Sequenzueberlauf | Ein Folgesegment mit numerisch kleiner 32-Bit-Sequenznummer wird nicht als unmittelbar anschliessend interpretiert, wenn das vorherige Ende oberhalb `2^32` liegt | BusyBox-Differential mit Start `0xfffffff0`, 24 Byte Prefix und Folgesequenz `8` |

Der Test fuehrt das ausgelieferte `trafficchart-sni` unter BusyBox-AWK aus. Das
Original behaelt den unvollstaendigen Stream-Prefix und lernt keinen SNI-Eintrag;
Go stimmt jetzt beim Stream- und Learn-Zustand ueberein. Dies schliesst nur die
konkrete Sequenzgrenzenabweichung, nicht die gesamte SNI-/Capture-Paritaet.

---

## Go146 – SNI-Capture-Map-Reader: AWK-SUBSEP-Schlüssel

| Bereich | Go146-Angleichung | Testnachweis |
|---|---|---|
| Verbundschlüssel | Der Reader verwendet die AWK-Verknüpfung der vier rohen Tuple-Felder mit `SUBSEP`; unterschiedliche Go-Struct-Tupel mit demselben AWK-Schlüssel überschreiben den Vorgänger | `TestSNIReaderMapReloadValidationMatchesOriginalBusyBoxAWK`, `TestSNIReaderSubsepCollisionUsesLastAWKRowAndPreservesFlushFields` |
| Hash-Traversierung | Ein vorhandener AWK-Hashknoten bleibt beim Overwrite in derselben Bucket-/Chain-Position; nur der Go-Seitenindex wird auf den zuletzt gelesenen Struct-Key umgestellt | `TestSNIReaderSubsepCollisionUsesLastAWKRowAndPreservesFlushFields` |
| Duplikat-/Zeilenzähler | Jede akzeptierte Zeile erhöht `mapCount`, auch wenn ihr AWK-Schlüssel bereits vorhanden ist; die Map enthält dennoch nur einen Wert je Verbundschlüssel | dieselben Tests sowie `TestSNIDuplicateRowsDriveEvictionCountLikeOriginalBusyBoxAWK` |
| Flush | Der zuletzt gespeicherte rohe Client-/Server-/Port-Text bleibt für die Dateiausgabe erhalten | `TestSNIReaderSubsepCollisionUsesLastAWKRowAndPreservesFlushFields` |

Der Differentialtest reproduzierte vor dem Fix 15 Go-Struct-Einträge gegenüber
14 AWK-Array-Einträgen. Der korrigierte Reader stimmt beim Map-Inhalt und beim
`nmap`-Zähler mit dem ausgelieferten `trafficchart-sni` unter BusyBox-AWK
überein. Das schließt diese konkrete Randfallabweichung, nicht die vollständige
SNI-/Capture- oder Gesamtsystem-Parität.

---

## Go145 – TC-Resolver-Cache prüft erneut die konfigurierte WAN-Priorität

| Bereich | Go145-Angleichung | Testnachweis |
|---|---|---|
| Raw-Fallback-Cache | Bei `C_FALLBACK=1` wird wie im Original die gesamte `tc_detect_wan_dev()`-Prioritätskette erneut geprüft, einschließlich des konfigurierten `wan_dev` vor `wan`/`wan6` und Default-Route | `TestTCFallbackCacheRechecksConfiguredLogicalWANBeforeDefaultRoute` |
| Laufzeitwechsel einer logischen WAN-Schnittstelle | Eine in netifd neu aktivierte `wan_dev`-Schnittstelle invalidiert den alten Fallback-Cache, auch wenn UCI, Default-Route und altes Gerät unverändert bleiben | Derselbe Test, BusyBox-Differentialvergleich mit dem ausgelieferten `tc_detect_wan_dev()` |

Die Fixture prüft `wan_dev='uplink'`: zunächst ist die logische Schnittstelle
inaktiv und `eth0` wird über die Default-Route gewählt. Anschließend liefert
netifd `l3_device=eth1`; `eth0` bleibt vorhanden und Default-Route. Go verwirft
den Raw-Fallback-Cache und löst `eth1` auf. Die erwarteten Geräte werden vor
und nach dem Wechsel direkt gegen `traffic-chart_original/trafficchart-common`
unter BusyBox geprüft.

Der Nachweis gilt für diesen Cache-Invalidierungsvertrag. Er beweist weder
die vollständige TC-Resolver-Parität noch sämtliche PPE-/Devlink- und
Multi-WAN-Zustände auf jeder OpenWrt-/Kernel-Version.

---

## Go144 – OpenWrt-Startup- und Shell-Parität

| Bereich | Go144-Angleichung | Testnachweis |
|---|---|---|
| `config_get_bool` | case-sensitive `get_bool()`-Werteliste ohne Trimmen; unbekannte Werte fallen auf den Default zurück | `TestUCIBoolMatchesOpenWrtGetBoolUnderBusyBox` |
| UCI-Abschnitt | Auswahl des Abschnitts `global` nach Namen, unabhängig vom deklarierten UCI-Typ | `TestLoadGlobalUCISelectsGlobalBySectionNameNotType` |
| Netify-Socket | Shell-konforme Zeichenklasse und leeres Prefix vor `.sock` | `TestValidNetifySocketMatchesBusyBoxShellSelector`, `TestNetifyAvailableAcceptsOnlySafeConfiguredUnixSocket` |
| Runtime-Dateien | `rm -f` lehnt auch leere Verzeichnisse ab; Symlinks werden als Einträge entfernt | `TestPrepareServiceEmptyAppsMapDirectoryMatchesBusyBoxRMF`, `TestPrepareServiceTreatsEmptyAppsMapDirectoryLikeRMF` |
| Runtime-Verzeichnis | Anlage und `chmod 0700` nur im `dns_names=1`-Zweig; App-Map-Bereinigung erfolgt zuvor | `TestPrepareServiceDoesNotCreateRuntimeDirectoryWhenDNSNamesDisabled`, `TestPrepareServiceCreatesRuntimeDirectoryOnlyForDNSBlock` |

Die Shell-Referenztests laufen mit BusyBox in der aktuellen Entwicklungsumgebung.
Sie decken die genannten Einzelverträge ab, nicht jede OpenWrt-Version oder
jede Dateisystem-Race-Bedingung.

---

## Go143 – Aggregator-Uptime-Feldsemantik

| Bereich | Go143-Aenderung | Testnachweis |
|---|---|---|
| `/proc/uptime` | AWK-`split(line, fields, " ")`-Feldwahl plus `+ 0`-Zahlenkoerzierung statt `strings.Fields`/striktem `ParseFloat` | `TestParseProcUptimeSecondsMatchesShippedBusyBoxAWK` (10 Faelle gegen BusyBox v1.37.0) |

Der Nachweis gilt fuer die Uptime-Feld-/Koerzierung, nicht fuer den gesamten
Aggregator oder jede BusyBox-Version.

---

## Go141 – TC-Qdisc-Matrix und Sample-End-to-End erweitert

| Bereich | Go141-Aenderung | Testnachweis |
|---|---|---|
| TC qdisc-Stats | 48 deterministische Root-/Backend-/Cfg-Kombinationen fuer `fq_codel`, `cake`, `tbf`, `htb`, `pfifo_fast`, `noqueue`; weitere MQ-/CAKE-MQ-/NSS- und Regression-Fixtures | `TestTCDevStatsMatchesShippedAWK` gegen `trafficchart-common`/BusyBox-AWK |
| CAKE-ECN | `marks` addiert den zuvor beobachteten `ecn_mark`-Wert wie `se[q] += marks_total` statt ihn zu ersetzen | generierte fq_codel-/Cake-Marks-Differentialfaelle in `TestTCDevStatsMatchesShippedAWK` |
| TC Sample | Multi-WAN mit getrennten IFBs, Cake-MQ, raw-RX und noqueue-Sysfs-Fallback (mit/ohne Redirect) | `TestTCSampleMatchesShippedTrafficchartTC` gegen das echte `trafficchart-tc` mit device-genauen `tc`-Stubs |

Die Matrix erhoeht die deterministische Abdeckung, beweist aber keine
Vollstaendigkeit ueber alle Kernel-/iproute2-/NSS-Versionen. Keine reale
OpenWrt-/Qualcomm-NSS-Hardwareabnahme und keine vollstaendige Aggregator-Seed-
Abnahme behauptet.

---

## Go140 – Differential-Abgleich Shell/AWK-Pfade

| Bereich | In Go140 abgeglichener Vertrag | Testnachweis |
|---|---|---|
| Conntrack proc identity | AWK-Headerfelder; SPI-Token bis ASCII-Space | `TestParseProcSecurityAssociationMatchesBusyBoxAWKExplicitSpaceSemantics` |
| NSS QoS | Shell-IFS fuer Ausschluss-/QDISC-Listen; case-sensitive Flag-Auswertung; rohe ASCII-`bulk_bytes`; grep-Praefix fuer FTP-Helper | `TestNSSQoSDNSRedirectExcludeSplittingMatchesShippedShellLoop`, `TestNSSQdiscOptionsUseShellIFSWordSplitting`, `TestNSSQoSOptionFlagsMatchShippedShellCase`, `TestNSSQoSBulkBytesRequiresRawDecimalToken`, `TestNSSFTPHelperDetectionMatchesShippedGrepPrefix` |
| Netify | Shell-IFS fuer Proxy-Ports; AWK-Normalisierung ausschliesslich wiederholter ASCII-Spaces | `TestNormalizedNetifyProxyPortsMatchesShippedShellIFSLoop`, `TestRewriteNetifyDefaultFilterUsesOriginalAWKSpaceNormalization` |
| Domains updater | sed-Feldextraktion der ersten Zeile; cmdline-Praefixsuche wie grep | `TestFirstDomainChecksumFieldMatchesShippedBusyBoxSed`, `TestIsDomainUpdaterCommandLineMatchesShippedBusyBoxGrep` |
| rpcd Status/Groups | AWK-Rohzeilen, CR-/LF-Semantik, sed-CR-Entfernung, Shell-Uptime/Freshness/Command-Substitution und Parameter-Sanitisierung | `rpcd_test.go`: BusyBox-Shell-/AWK-/sed-Differentialtests |
| rpcd History | `tail -n`-Fenster, `^\{`-Zeilenauswahl, rohe `substr()`-Dimension-Splices, originaler `slim`-Regex, Bytebudget und `nextSkip` | `TestRPCHistoryTextTransformMatchesShippedBusyBoxAWK`, `TestRPCHistoryPaginationMatchesShippedBusyBoxAWK` |

Die hier genannten Tests vergleichen die jeweils genannten Teilvertraege mit
BusyBox v1.37.0 in der aktuellen Entwicklungsumgebung. Sie belegen nicht die
Vollstaendigkeit der jeweiligen Komponenten. Der Go-Modulvertrag bleibt
`go 1.22`; ausgefuehrt wurde mit Go 1.23.2.

**Weiter offen:** reale OpenWrt-/Qualcomm-NSS-Laufzeit- und Hardwaretests,
vollstaendige externe Aggregator-Referenz-Seeds, breite TC-Qdisc-/Backend-/cfg-
Differentialmatrizen sowie nicht abgedeckte Randfaelle der gesamten Conntrack-,
NSS-QoS-, Netify-, Domains- und rpcd-Implementierungen. Go140 ist keine
Gesamtabnahme auf 1:1-Paritaet.

---

## Go139 – trafficchart-tc: Netlink-Stats, Sample-Differentialtest und Resolver-Fallback

Fortsetzung der TC-Portierung gegen `traffic-chart_original/trafficchart-tc` und
`trafficchart-common`. Der Linux-Netlink-Pfad liefert jetzt die fuer die
Shaper-Auswertung benoetigten Zusatzstatistiken, statt nur `Sent`, `backlog` und
`marks` auszugeben:

- `fq_codel`: `TCA_STATS_APP` mit `maxpacket`, `drop_overlimit`,
  `new_flow_count`, `new_flows_len`, `old_flows_len`, ECN- und Memory-Werten.
  Die beiden Flow-Listenlaengen werden als eigene Textzeile ausgegeben, wie es
  der Originalparser erwartet.
- NSS `nssfq_codel`: NSS-spezifische 64-Bit-Zaehler und Flow-Listenwerte.
- CAKE: Tin-Tabelle mit `target`, Memory-Limit/-Belegung, `sp_flows`,
  `bk_flows`, `max_len`, Marks und CAKE-Bitrate. Groessen-, Zeit- und
  Bitratenformatierung folgt den iproute2-Textformaten; Tin-Indizes werden
  numerisch sortiert.
- `shapeDetails()` bildet die festen JSON-Member des AWK-Originals einschliesslich
  `null`-/Leerstring-/Nullwerten ab. NSS-Shaper-JSON stammt aus dem ausgewaehlten `nsstbl`-Qdisc; ein generisches Qdisc allein ergibt im NSS-Modus `{}`.

Neu sind zwei Differentialtests gegen die ausgelieferten Originalskripte:
- `TestTCSampleMatchesShippedTrafficchartTC`: fuehrt das echte
  `trafficchart-tc` unter BusyBox `sh`/`awk` mit gestubbten `tc`/`uci`/`devlink`
  aus und vergleicht beide Ausgabezeilen mit `TCCollector.Sample()` fuer drei
  Fixtures (Generic/CAKE-Redirect, Generic-MQ mit mehreren fq_codel-Queues,
  NSS mit gemeinsamem `nssifb` und mehreren WANs).
- `TestTCDevRateKbitMatchesBusyBoxAWK`: vergleicht die Rate-Umwandlung mit dem
  originalen BusyBox-AWK-Block fuer 21 normale und adversariale Tokens,
  einschliesslich Dezimal-Bruchteilen, Hex-/Exponent-Schreibweise und Overflow.
  Die Portierung verwendet AWK-`int()`-Abschneiden statt Go-Rundung.

Der Resolver markiert jetzt sowohl ubus-`l3_device` als auch Default-Route-WANs
als Fallback, wenn diese ueber die automatische WAN-Erkennung gewaehlt wurden.
Die Reihenfolge `wan`, `wan6`, Default-Route und die originalen
`TC_DIAG`-Texte werden durch Fake-ubus- und Failover-Tests geprueft. Die
Ingress-Redirect-Auswertung bleibt auf Ingress-Filter beschraenkt; die
konventionelle/alleinige IFB-Auswahl erfolgt vor dem Rate-Check.

Verifiziert in dieser Umgebung (Go 1.23.2, BusyBox 1.36.1; Modulziel bleibt
Go 1.22): `go test ./... -count=1`, `go vet ./...`, `gofmt` sauber sowie
statische Linux-Cross-Builds amd64, arm64, armv7 und mipsle/softfloat PASS.
Die vier aktualisierten Binaries liegen in `go/build/`.

**Noch keine Gesamtabnahme:** Der End-to-End-Test deckt drei deterministische
TC-Topologien ab, nicht jede Kernel-/iproute2-/NSS-Kombination. Der vollstaendige
byteweise Differentiallauf von `tc_dev_stats` ueber breite Qdisc-/Backend-/cfg-
Matrizen ist in diesem Quellstand noch nicht vorhanden. Weitere awk-Feld- und
Randfallpruefungen des `tc.go`-Textparsers sowie reale OpenWrt-/Qualcomm-NSS-
Hardwarevalidierung bleiben offen. Andere noch offene Portierungsbereiche
(conntrack, `nss_qos_*`, `netify_filter`, `domains_update`, `rpcd` usw.) sind
von diesem TC-Schritt nicht abgeschlossen.

---

## Go135 – wan_dev-Wortteilung wie die Shell (IFS) statt strings.Fields / Sonderzeichen

Audit der beiden `wan_dev`-Verbraucher gegen das Original:
- `trafficchart-v6prefixes` (`for w in $(uci -q get ...wan_dev)`) und
- `trafficchart-common tc_resolve` (`for w in $cfg`).
Beide teilen mit Standard-IFS: nur Leerzeichen, Tab, Newline. CR/VT/FF/NBSP/NEL
bleiben im Wort und machen es ungueltig (`add_wan_iface`/`tc_dev_of` pruefen
`[A-Za-z0-9._@-]`).

Abweichungen in Go (vorher):
- `helpers.go` (`discoverWANInterfaces`): `strings.Fields` trennte zusaetzlich an
  CR/VT/FF/NBSP/NEL, sodass ungueltige Tokens in gueltige Teile zerfielen und
  Geraete faelschlich als WAN ausgeschlossen wurden (6 Faelle am echten
  `trafficchart-v6prefixes` reproduziert).
- `tc.go` (`resolve`): trennte an `,` und `;` (Original: Teil des Wortes) und
  nicht an Tab/Newline. `wan_dev 'eth1,eth0'` loeste zu [eth1 eth0] statt zur
  Auto-Erkennung auf; Tab-getrennte Listen wurden nicht geteilt.
- `tc.go` (`resolveDevice`): fehlende Vorabpruefung des Namenszeichensatzes aus
  `tc_dev_of`, bevor ubus befragt wird.

Aenderung: neue `shellFields()` (Space/Tab/Newline); beide `wan_dev`-Pfade nutzen
sie; `resolveDevice` prueft `tcDevOfNameRE` vor dem ubus-Aufruf.

Tests:
- `TestIPv6LANPrefixPatternWANDevSplittingMatchesShellWordSplitting`: 10 Werte,
  Ausgabe byteweise gegen das echte `trafficchart-v6prefixes` (vor Fix: 6 FAIL).
- `TestTCResolveWANDevUsesShellWordSplitting` (Negativkontrolle mit altem Code:
  3 FAIL: Komma, Semikolon, Tab).

Nicht erfasst: Shell-Pfadnamenexpansion (Glob) bei unquotierten Woertern;
Namen mit mehr als 64 bzw. 15 Zeichen (praktisch nicht beobachtbar, IFNAMSIZ 15);
`tc_detect_wan_dev` reicht `$cfg` als Ganzes weiter (eigener Vergleich offen).

Verifiziert (Go 1.22.2, BusyBox v1.36.1): `go test -p 1 ./...` PASS, `go vet`
PASS, `gofmt` sauber, Cross-Builds amd64/arm64/armv7/mipsle PASS.
Nicht behauptet: vollstaendige Systemparitaet, Race-Lauf, Hardwarevalidierung.

---

## Go134 – ip-neigh/addr/route-Parser mit awk-Feldtrennung

Fortsetzung des Go133-Audits fuer die `ip`-Ausgaben, die das Original mit awk
liest (`trafficchart-hosts:215/270`, `trafficchart-v6prefixes:33/87`,
`trafficchart-common:830`). Indexgrenzen (`i=2; i<NF`, `i=1; i<NF`) stimmten
bereits; nur die Feldtrennung wich ab (`strings.Fields` trennt an NBSP/NEL).

Aenderung: die vier Parser in `helpers.go` (`ip neigh`, `ip addr`, Route-Praefix-
Zeilen, `addRouteDev`) verwenden `awkFields()`.

Tests: `TestHostsLeaseAndNeighbourRowsMatchShippedHelper` enthaelt neue Fixtures
(`lladdr<NBSP>mac`, zweites `lladdr` hinter NEL, `inet<NBSP>addr`), verglichen mit dem
echten `trafficchart-hosts` unter BusyBox. Vor dem Fix schlugen die Faelle
`neighbours` und `router addresses` fehl, danach PASS.

Weiterhin nicht umgestellt: `helpers.go:998` (konfigurierte WAN-Liste; im Original
Shell-Wortteilung per IFS, nicht awk, daher eigener Vergleich), conntrack/route/tc/
nss_qos-Parser und die restlichen Aufrufer aus Go133.

Verifiziert (Go 1.22.2, BusyBox v1.36.1): `go test -p 1 ./...` PASS, `go vet`
PASS, `gofmt` sauber, Cross-Builds amd64/arm64/armv7/mipsle PASS.
Nicht behauptet: vollstaendige Systemparitaet, Race-Lauf, Hardwarevalidierung.

---

## Go133 – awk-Standard-FS statt strings.Fields (fstab-Mount-Erkennung)

Audit aller `strings.Fields`-Aufrufe gegen awks Standard-`FS=" "`: `strings.Fields`
trennt an Unicode-Whitespace (U+00A0, U+0085, U+2003 ...), awk (BusyBox,
byteweise) nur an ASCII-Leerzeichen/Tab. Gemessen am Original-Filter
`awk '$1 !~ /^#/ && NF >= 2 { print $2 }' /etc/fstab` (trafficchart-agg:276):
`a<NBSP>b /mnt/x ext4` ergibt in awk 3 Felder und `$2=/mnt/x`, in Go
vorher 4 Felder und `b`; mit U+0085 zwischen Geraet und Mountpunkt war es
umgekehrt.

Aenderung:
- Neue zentrale `awkDefaultFSSpace()`, `awkFields()`; `awkFirstField()` baut darauf auf.
  Die versionsabhaengige CR/VT/FF-Entscheidung (siehe Go132) liegt jetzt an
  genau einer Stelle.
- `readEtcFstabTargets()` verwendet `awkFields()`.
- Tests: `TestAWKFieldsMatchBusyBoxDefaultFS` (Differential gegen `busybox awk`,
  CR/VT/FF versionsbewusst), `TestReadEtcFstabTargetsUsesAWKFields`
  (Negativkontrolle: scheitert mit dem alten `strings.Fields`).

Noch nicht auf awk-FS umgestellt, weil Eingaben aus Kernel/Tools (`/proc/*`,
`ip`) oder eigenen Formaten ohne exotischen Whitespace: aggregate.go
(`/proc/uptime`), helpers.go (`ip neigh/addr/route`), history_persist.go
(`/proc/mounts`), linkaccount.go (Kalibrierzeile), memory.go, tc.go,
conntrack_proc_identity_linux.go, route_linux.go, nss_qos_*. Einzelne
Differentialpruefung bleibt offen.

Verifiziert (Go 1.22.2, BusyBox v1.36.1): `go test -p 1 ./...` PASS, `go vet`
PASS, `gofmt` sauber, Cross-Builds amd64/arm64/armv7/mipsle PASS.
Nicht behauptet: vollstaendige Systemparitaet, Race-Lauf, Hardwarevalidierung.

---

## Go132 – RDNS-Differentialtest versionsbewusst (BusyBox 1.36.1 vs. 1.37.0)

Beim Wiederaufsetzen von Go131 in einer frischen Umgebung (Go 1.22.2,
BusyBox v1.36.1) schlug `TestRDNSPTRValidationMatchesShippedPipeline` fehl. Ursache
ist keine Regression des Go-Codes, sondern eine Versionsabhaengigkeit des
Referenz-awk: Der Go-Helfer `awkFirstField()` bildet das an BusyBox v1.37.0
gemessene Verhalten ab (CR/VT/FF bleiben Teil von `$1`). BusyBox v1.36.1
(OpenWrt 24.10) trennt `$1` dagegen an jedem `isspace()`-Byte und liefert fuer
die PTR-Antworten `"cr.example.\r"` und `"\vvtab.example."` gueltige Namen, die
Go verwirft.

Aenderung: Der Test sondiert das lokale `busybox awk` (`busyBoxAWKDefaultFSSplitsCRVT`)
und laesst die beiden versionsabhaengigen Fixtures 10.0.1.16/17 nur dann aus,
wenn das lokale awk vom festgelegten v1.37.0-Verhalten abweicht; das wird per
`t.Logf` ausgegeben. Alle anderen PTR-Fixtures laufen unveraendert gegen die
Referenz. Produktionscode wurde nicht geaendert.

**Entschieden (Go133):** Referenz bleibt das an BusyBox v1.37.0 gemessene Verhalten; es gibt keine Laufzeit-BusyBox im Go-Port. Urspruengliche Frage: Welche BusyBox-Version laeuft auf dem
Zielsystem? OpenWrt 24.10 liefert v1.36.1, neuere Zweige v1.37.x. Fuer echte
1:1-Paritaet muss `awkFirstField()` (und jede weitere Stelle mit awk-Default-FS)
auf die tatsaechliche Zielversion festgelegt werden. Bis dahin gilt weiter das
v1.37.0-Verhalten.

Verifiziert fuer Go132 (Go 1.22.2, BusyBox v1.36.1):
- `go test -p 1 ./... -count=1 -timeout=240s`: PASS (cmd und internal).
- `go vet ./...`: PASS; `gofmt -l .`: ohne Befund.
- Statische CGO-freie Linux-Builds: amd64, arm64, armv7 und mipsle softfloat: PASS.

Nicht behauptet: vollstaendige funktionale Systemparitaet, Race-Lauf,
externe Aggregator-Referenz-Seeds, OpenWrt-/Qualcomm-NSS-Hardwarevalidierung.

---

## Go131 – DNS-Restore-Duplikate und ausgelieferter Quellstand konsolidiert

Der Arbeitsordner von Go130 enthielt bereits neuere DNS-Aenderungen als das
ausgelieferte `traffic-port-go130.zip`. Dieses Archiv war deshalb veraltet.
Go131 wird aus dem aktuellen Arbeitsordner erzeugt und schliesst diese
Auslieferungsluecke.

Der Startup-Restore aus `trafficchart-dns` wurde mit dem tatsaechlichen
AWK-Block unter BusyBox verglichen. Bei mehrfach vorhandenen DNS-Schluesseln
verwirft das Original eine Duplikatzeile vollstaendig, wenn deren `expiry`
kleiner als die bereits geladene Zeile ist. Ein hoeherer `keep`-Wert allein
rechtfertigt keine Ersetzung. Go bewahrt nun dabei App, Gruppen, expiry und
keep der urspruenglichen Zeile. Gleiches bzw. spaeteres expiry darf weiterhin
die komplette Zeile ersetzen, gemaess Restore-Block.

Die zwei getrennten DNS-Reader bleiben erhalten: `dns.map` akzeptiert die
abweichenden Feld-/keep-Fallback-Regeln des Live-Readers; `dns.old` verlangt
sieben Felder und eine rein numerische keep-Angabe. Der gemeinsame AWK-Zahlen-
Pfad bildet Dezimal-/Exponent-/Praefixwerte und die im Original beobachtete
BusyBox-NaN-Vergleichssemantik ab. Der Startup-Restore behaelt rohe nichtleere
Client-/IP-/Host-Felder und verwirft Zeilen mit abgelaufenem keep.

Neue bzw. einschlaegige Differential-/Regressionstests:
- `TestDNSExistingMapDuplicateRowsUseExpiryGuardLikeOriginalBusyBoxAWK`
- `TestDNSExistingMapRestoreKeepsRawFieldsAndDropsExpiredLikeOriginalBusyBoxAWK`
- `TestDNSMapExpiryAndKeepNumericCoercionMatchesOriginalBusyBoxAWK`
- `TestDNSOldMapRequiresSevenFieldsAndDigitKeepLikeOriginalBusyBoxAWK`

Verifiziert fuer Go131:
- `go test -p 1 ./... -count=1 -timeout=240s`: PASS (cmd und internal).
- Die vier gezielten DNS-Tests: PASS.
- `go vet ./...`: PASS.
- Fokussierter Race-Lauf fuer die vier DNS-Tests: PASS.
- `make verify-layout`: PASS.
- `sh -n openwrt/trafficchart`: PASS; Init-Adapter Modus 755.
- Statische CGO-freie Linux-Cross-Builds: amd64, arm64, armv7 und mipsle
  softfloat: PASS.

Weiter offen: vollstaendige funktionale Systemparitaet, vollstaendige externe
Aggregator-Referenz-Seeds und reale OpenWrt-/Qualcomm-NSS-Hardwarevalidierung.
Es wurde kein vollstaendiger Race-Lauf und keine Hardwareabnahme behauptet.

---

## Go130 – apps.map-Zeilensemantik und AWK-Expiry-Vergleiche in SNI/RDNS

Ein erneuter direkter Vergleich mit `trafficchart-agg` zeigte, dass der Go-
Aggregator bei `apps.map` bisher nicht jede gueltige Eingabezeile als
unabhaengigen Beleg behandelte. Der Original-Reader fuehrt `namap++` fuer jede
Zeile mit nichtleerem Key und mindestens zwei Feldern aus, aktualisiert
Host/App-Zuordnungen vor der Tuple-Validierung und beobachtet nur anschliessend
gueltige TCP-/UDP-Tuples. Eine eindeutige Go-Map allein verlor Duplikate,
leere App-Belege, Host/App-Evidenz aus ungueltigen Tuple-Keys und damit auch
korrekte Incomplete-/Ordering-Informationen.

`loadAppsMap()` behaelt die Originalzeilen jetzt geordnet in
`appMapRows`. `rebuildNetifyIndex()` beobachtet jede akzeptierte Zeile und
zaehlt sie wie `namap`; Tuple-Beobachtung ist davon getrennt. Leere Hostwerte
ueberschreiben keinen vorherigen Host, weil das AWK-Original `amap` und
`ahost` separat fuehrt. Nicht-TCP/UDP-Keys und malformed Tuple-Keys bleiben
fuer die Host/App-Map erhalten, wenn sie einen Separator enthalten. Der
Versionsmarker wird durch ein einzelnes AWK-`getline` gelesen.

Ein weiterer BusyBox-AWK-Differentialvergleich fuer `load_rdns_map()` ergab,
dass BusyBox beim konkreten `NaN <= epoch_now`-Ausdruck `true` liefert,
waehrend ein direkter Go-IEEE-754-Vergleich `false` liefert. Dadurch hatte Go
einen RDNS-Namen behalten, den das Original verwirft. Die neue zentrale
`busyBoxAWKLessEqual()`-Hilfe wird in `load_rdns_map()` und `load_sni_map()`
verwendet und reproduziert diesen beobachteten BusyBox-Vergleich.

Der RDNS-Reader uebernimmt ausserdem `expiry = f[3] + 0` und `clean_host()`-
Verhalten statt eines strikten Integer-Parsers und eines anderen Hostname-
Cleaners. Sein Versionsmarker verwendet genau einen `getline`-Record; CR und
Leerzeichen bleiben Teil des Markers, nur LF wird entfernt. Die vorhandene
unbegrenzte Record-Lesung bleibt erhalten.

Neue bzw. erweiterte Differential-/Regressionstests:
- `TestLoadAppsMapPreservesAWKRowsDuplicatesAndInvalidTupleEvidence`
- `TestAppsMapVersionMarkerUsesSingleExactAWKGetline`
- `TestRDNSMapExpiryAndHostCleaningMatchOriginalBusyBoxAWK`
- `TestRDNSVersionMarkerUsesSingleExactAWKGetline`
- `TestRDNSMapReaderAcceptsLongRecordsLikeOriginalBusyBoxAWK`
- `TestAggregatorSNIMapExpiryNumericCoercionMatchesShippedBusyBoxAWK`

Verifiziert fuer Go130:
- `go test -p 1 ./... -count=1 -timeout=150s`: PASS (cmd und internal packages).
- `go vet ./...`: PASS.
- Fokussierte Race-Tests fuer apps.map, sni.map und rdns.map: PASS.
- BusyBox-AWK-Differentialtests: PASS.
- `make verify-layout`: PASS.
- `sh -n openwrt/trafficchart`: PASS; Init-Adapter Modus 755.
- Statische CGO-freie Linux-Cross-Builds: amd64, arm64, armv7 und mipsle: PASS.

Nicht nachgewiesen bleiben vollstaendige funktionale 1:1-Systemparitaet,
externe Aggregator-Referenz-Seeds und reale OpenWrt-/Qualcomm-NSS-
Hardwarevalidierung. Kein vollstaendiger Race-Lauf oder Hardwareabnahme
behauptet.

---

## Go129 – SNI- und Aggregator-Map-Reader ohne kuenstliche Zeilenlaengenbegrenzung

Ein direkter Vergleich mit den Original-AWK-`getline`-Readern zeigte, dass
beide Go-Map-Reader Zeilen ueber 64 KiB anders behandelten: `trafficchart-sni`
brach mit `bufio.Scanner: token too long` ab; `trafficchart-agg` verwarf die
ueberlange Zeile nach demselben Scannerfehler. Das Original-AWK akzeptiert
solche vollstaendigen Records, sofern die uebrigen Felder gueltig sind.

Beide Pfade verwenden jetzt `forEachAWKLine()` auf Basis von
`bufio.Reader.ReadString()` statt eines `bufio.Scanner` mit fester Token-Grenze.
Das Verhalten entfernt nur das abschliessende LF; ein vorangehendes CR bleibt
Teil des Records, und auch ein letzter Record ohne abschliessendes LF wird
verarbeitet. Die Aenderung betrifft sowohl den Map-Reload des SNI-Capture-
Readers (`sni.go`) als auch den Aggregator-Reader (`aggregate.go`).

Die BusyBox-AWK-Differentialtests enthalten nun auf beiden Pfaden eine
70-KiB-Adresskomponente in einer ansonsten gueltigen Map-Zeile. Zusaetzlich
prueft `TestForEachAWKLineHasNoScannerLimitAndPreservesRecordBoundaries` lange
Records, CRLF, Leerzeilen und einen nicht newline-terminierten letzten Record.

Ausserdem wurde `extractAWKFunction()` fuer eingerueckte und nicht-eingerueckte
AWK-Funktionsdeklarationen korrigiert. Damit laufen die extrahierten Original-
Funktionen `learn()` und `row_keep()` jetzt zuverlaessig durch dieselbe
Referenzhilfe. Ein fehlerhafter Testzugriff auf `pair` ausserhalb seines
Schleifenbereichs in `appstream_test.go` wurde ebenfalls korrigiert.

Differential-/Regressionstests:
- `TestAggregatorSNIMapAddressAndHostnameNormalizationMatchesShippedBusyBoxAWK`
- `TestSNIReaderMapReloadValidationMatchesOriginalBusyBoxAWK`
- `TestForEachAWKLineHasNoScannerLimitAndPreservesRecordBoundaries`
- `TestSNIDuplicateRowsDriveEvictionCountLikeOriginalBusyBoxAWK`
- `TestFoldLiveDevicesMatchesShippedRowKeepOnTies`
- `TestAppStreamTupleAddressNormalizationMatchesShippedBusyBoxAWK`

Verifiziert fuer Go129:
- `go test -p 1 ./... -count=1 -timeout=180s`: PASS.
- `go vet ./...`: PASS.
- Fokussierte Race-Tests fuer beide Map-Reader, AWK-Extraktion und Duplikat-/Eviction-Pfade: PASS.
- BusyBox-AWK v1.37.0-Differentialtests einschliesslich 70-KiB-Records: PASS.
- `make verify-layout`: PASS.
- `sh -n openwrt/trafficchart`: PASS; Init-Adapter Dateimodus 755.
- Statische CGO-freie Linux-Cross-Builds: amd64, arm64, armv7 und mipsle PASS.

Nicht nachgewiesen bleiben vollstaendige funktionale 1:1-Systemparitaet,
vollstaendige externe Aggregator-Referenz-Seeds und reale OpenWrt-/Qualcomm-
NSS-Hardwarevalidierung. Kein Voll-Race-Lauf und keine Hardwareabnahme behauptet.

---

## Go128 – AWK-Referenzextraktion und SNI-Duplikat-Differentialtest

Der Test-Helper `extractAWKFunction()` erkannte zuvor nur ein nicht-eingeruecktes
`function ` in der Folgezeile. In den eingebetteten Shell-AWK-Programmen sind
Funktionsdeklarationen jedoch eingerueckt. Das fuehrte dazu, dass der neue
SNI-Duplikat-Differentialtest `learn()` nicht isolieren konnte. Der Scanner
verarbeitet jetzt jede Folgezeile und entfernt horizontale Einrueckung zur
Erkennung der naechsten Funktionsdeklaration. Ein erster Scanner-Entwurf
uebersprang jede zweite Zeile; auch dieser Fehler ist im finalen linearen
Zeilenscanner beseitigt.

Der COUNT-/ROW-Ausdruck des SNI-Duplikat-Tests uebergab BusyBox ausserdem eine
literal maskierte `\\n`-Sequenz. Jetzt werden echte AWK-Zeilentrenner erzeugt.
Der Test fuehrt die aus `trafficchart-sni` extrahierte Originalfunktion
`learn()` mit 4096 duplizierten Map-Zeilen aus und vergleicht `nmap` sowie
ueberschriebene eindeutige Array-Eintraege mit dem Go-Reader.

Differential-/Regressionstests:
- `TestSNIDuplicateRowsDriveEvictionCountLikeOriginalBusyBoxAWK`
- `TestFoldLiveDevicesMatchesShippedRowKeepOnTies`
- alle bestehenden Shell-AWK-Funktionsextraktoren, die denselben Helper nutzen

Verifiziert fuer Go128:
- `go test -p 1 ./... -count=1 -timeout=180s`: PASS.
- `go vet ./...`: PASS.
- Fokussierte Race-Tests fuer SNI-/Aggregator-Referenzpfade: PASS.
- BusyBox-AWK-Differentialtests: PASS.
- `make verify-layout`: PASS.
- `sh -n openwrt/trafficchart`: PASS; Init-Adapter Dateimodus 755.
- Statische CGO-freie Linux-Builds: amd64, arm64, armv7, mipsle PASS.

Nicht nachgewiesen bleiben vollstaendige funktionale 1:1-Systemparitaet,
vollstaendige externe Aggregator-Seed-Paritaet sowie reale OpenWrt-/Qualcomm-
NSS-Hardwarevalidierung. Ein kompletter Race-Lauf wurde nicht ausgefuehrt.

---

## Go127 – Aggregator-SNI-Map und AWK-Zahlenpraefixe weiter angeglichen

Go127 fuehrt den verifizierten Go126-Capture-Map-Reader mit weiteren direkten
Paritaetskorrekturen fuer `trafficchart-agg` zusammen. Der Capture-Reader aus
Go126 bleibt erhalten; die Aenderungen betreffen die getrennte, vom Aggregator
geladene `sni.map`.

- `v6full()` wird als Original-Texttransformation nachgebildet. Die Map-Adressen
  werden nicht vorzeitig mit dem strengeren Go-IP-Parser kanonisiert; dadurch
  bleiben IPv4-mapped-IPv6, Zonen und nicht-IP-Textdarstellungen im AWK-Keyraum.
- `clean_host()` und `is_ip_literal()` werden mit den tatsaechlichen
  Originalfunktionen verglichen. ASCII-Whitespace, genau ein abschliessender
  Punkt, doppelte Punkte, numerische IPv4-Literale und Label-Grenzen folgen dem
  Shell-Original.
- Der Versionsmarker wird wie ein einzelnes AWK-`getline` gelesen: nur der
  erste Record zaehlt; Leerzeichen und CR bleiben erhalten, nur `\n` wird
  entfernt.
- Der Capture-SNI-Reader uebernimmt numerische Quellports auch mit fuehrenden
  Nullen in den numerischen Schluesselanteil und behaelt parallel die rohe
  AWK-Schluesselzeichenfolge. Der Flush normalisiert die Ausgabe weiterhin mit
  `printf "%d"` wie das Original.
- Das `expiry + 0`-Verhalten bildet BusyBox-AWK/strtod nach, einschliesslich
  Dezimal- und Exponentpraefixen, Hex-Integern und Hex-Floats, nachgestelltem
  Text sowie unvollstaendigen `p`-Exponenten. `inf` und `nan` behalten ihre
  IEEE-Vergleichssemantik.

Neue bzw. erweiterte Differentialtests:
- `TestAggregatorSNIMapAddressAndHostnameNormalizationMatchesShippedBusyBoxAWK`
- `TestAggregatorSNIMapExpiryNumericCoercionMatchesShippedBusyBoxAWK`
- `TestSNIReaderRawPortKeysAndFlushFormattingMatchBusyBoxAWK`
- `TestBusyBoxAWKNumericValueMatchesHexFloatPrefixes`
- `TestSNIMapVersionReadMatchesSingleBusyBoxAWKGetline`
- bestehende Portakzeptanz- und Go126-Capture-Map-Reload-Tests

Der BusyBox-Vergleich wird mit `/usr/bin/busybox awk` gegen extrahierte
Originalfunktionen bzw. Original-Ausdruecke ausgefuehrt. Go127 ist ein weiterer
Zwischenstand; vollstaendige funktionale Systemparitaet und reale OpenWrt-/NSS-
Hardwareparitaet sind damit nicht nachgewiesen.

Verifiziert fuer Go127:
- `go test -p 1 ./... -count=1 -timeout=120s`: PASS.
- `go vet ./...`: PASS.
- Fokussierter Race-Lauf fuer Aggregator-SNI-Map, Hex-Float, Marker-Read und
  Capture-SNI-Map-Reload/-Flush: PASS.
- BusyBox-AWK-Differentialtests: PASS (BusyBox v1.37.0 tatsaechlich ausgefuehrt).
- `make verify-layout`: PASS.
- `sh -n openwrt/trafficchart`: PASS; Init-Adapter Dateimodus 755.
- Statische CGO-freie Linux-Cross-Builds: amd64, arm64, armv7 und mipsle PASS.
- Keine reale OpenWrt-/Qualcomm-NSS-Hardwarevalidierung; keine vollstaendige
  Systemabnahme behauptet.

---

## Go126 – SNI-Capture-Map-Reload und AWK-Expiry-Flush-Semantik

Der Startup-Reader in `trafficchart-sni` wurde direkt gegen den unveraenderten
Originalblock `while ((getline oldline < MAP)>0)` plus die Originalfunktionen
`valid_name()` und `tls_port()` geprueft. Go verwendet fuer vorhandene Map-Zeilen
jetzt die strikte bereits-lowercase Hostnamenvalidierung des AWK-Readers statt
der allgemeinen normalisierenden Host-Cleaner. Dadurch werden Grossbuchstaben,
Punkt-Randfaelle, doppelte Punkte und Whitespace nicht nachtraeglich akzeptiert.

Die Reload-Ablaufzeit wird mit AWK-numerischer Konvertierung verglichen. Die
float64-Sekunden bleiben fuer Ablauf-, Verlängerungs- und Eviction-Vergleiche
erhalten. Beim Flush bildet `formatAWKMapExpiry()` BusyBox `printf "%.0f"` ab,
einschliesslich `inf`, `-inf`, `nan` sowie Rundung von Bruchwerten.

Neue Differentialtests:
- `TestSNIReaderMapReloadValidationMatchesOriginalBusyBoxAWK`: extrahiert den
  tatsaechlichen Reload-Loop, `valid_name()` und `tls_port()` aus
  `trafficchart-sni` und vergleicht die geladenen Werte mit Go.
- `TestSNIMapExpiryFormattingMatchesBusyBoxAWK`: vergleicht die tatsaechliche
  BusyBox-Formatierung `%.0f` fuer Bruchwerte und nicht-endliche Zahlen.

Verifikation Go126:
- `go test -p 1 ./... -count=1 -timeout=300s`: PASS.
- `go vet ./...`: PASS.
- Fokussierter Race-Lauf fuer SNI und Conntrack-Invalidierung: PASS.
- `make verify-layout` im `go/`-Projektverzeichnis: PASS.
- `sh -n openwrt/trafficchart`: PASS; Init-Adapter Dateimodus 755.
- Statische CGO-freie Linux-Builds amd64, arm64, armv7 und mipsle: PASS.
- BusyBox-AWK-Differentialtests wurden tatsaechlich ausgefuehrt.

Go146 schließt die hier vormals dokumentierte `SUBSEP`-Kollisionslücke:
Rohfelder bleiben unverändert, identische AWK-Verbundschlüssel überschreiben
sich wie im Original, und `nmap` zählt jede akzeptierte Zeile. Die weitere
SNI-/Capture-Referenzabdeckung und die Gesamtsystem-Parität bleiben offen.

---

## Go124 – AWK-Zahlensemantik fuer SNI-Quellports uebernommen

Ein zweiter Vergleich des gleichen `load_sni_map()`-Pfads zeigte, dass das
AWK-Original `sport` lediglich gegen `^[0-9]+$` prueft und anschliessend mit
`(sport + 0)` in den Schluessel uebernimmt. Anders als `dport` wird `sport`
nicht auf 16 Bit begrenzt. Fuehrende Nullen und grosse numerische Werte werden
von BusyBox awk numerisch normalisiert; Werte ausserhalb des signed-Integer-
Bereichs verwenden BusyBox' `CONVFMT`-Darstellung. Go hatte bisher mit
`ParseUint(..., 16)` zusaetzlich eine 16-Bit-Grenze erzwungen.

Der Aggregator verwendet jetzt `busyBoxAWKDigitNumberKey()` fuer genau diese
Konvertierung und `parseAWKMapDestinationPort()` fuer den abweichenden
Originalvertrag von `dport` (Ziffernfolge und numerischer Bereich 1..65535).
Die Capture-SNI-Portallowlist ist davon weiterhin getrennt.

Die BusyBox-Differentialfixture prueft zusaetzlich Quellports 70000,
`00080`, 9007199254740993 und 9223372036854775807, fuehrende Nullen am
Zielport sowie ungültige `+`-Praefixe. Das Ergebnis fuer alle Tupelschluessel
wird gegen die tatsaechlichen Funktionen des mitgelieferten AWK-Originals
verglichen.

Differential-/Regressionstests:
- `TestAggregatorSNIMapAcceptsEveryValidServerPortLikeOriginalAWK`
- `TestFlowSNITupleInvalidationIncludesNonTLSPortsLikeOriginalAWK`
- `TestAggregatorSNIMapPortAcceptanceMatchesShippedBusyBoxAWK`

Verifiziert fuer Go124:
- `go test -p 1 ./... -count=1 -timeout=300s`: PASS.
- `go vet ./...`: PASS.
- Fokussierte Race-Tests fuer SNI-Map und Conntrack-Invalidierung: PASS.
- `make verify-layout`: PASS.
- `sh -n openwrt/trafficchart`: PASS; Dateimodus 755.
- Statische CGO-freie Linux-Builds: amd64, arm64, armv7, mipsle: PASS.
- BusyBox-AWK-Referenz wurde tatsaechlich ausgefuehrt und mit Go verglichen.

Gesamtsystem-Paritaet bleibt offen.

---

## Go123 – SNI-Map-Portvertrag des Aggregators mit AWK-Original abgeglichen

Der Vergleich der `load_sni_map()`-Implementierung in
`traffic-chart_original/trafficchart-agg` mit `Aggregator.loadSNIMap()` zeigte
eine echte Portabweichung: Das AWK-Original akzeptiert jeden numerischen
Zielport von 1 bis 65535. Nur der Capture-Writer `trafficchart-sni` begrenzt
neu gelernte SNI-Eintraege auf seine TLS-Portliste. Go hatte diese Capture-
Allowlist zusaetzlich beim Lesen der Aggregator-Map angewendet und damit
veroeffentlichte SNI-Zuordnungen fuer sonstige gueltige TCP-Ports verworfen.

`aggregate.go` akzeptiert jetzt im Aggregator-Map-Reader den AWK-Portbereich
1..65535. `flowSNITupleKeys()` wendet ebenfalls keine TLS-Port-Allowlist mehr
an, damit Conntrack-Aenderungen alle vom Aggregator lesbaren TCP-Tupel
invalidieren koennen. Die TLS-Portbegrenzung bleibt im Capture-/SNI-Lernpfad
(`sni.go`, `capture_native.go`) bestehen, wo sie dem Original entspricht.

Neue Regression-/Differentialtests:
- `TestAggregatorSNIMapAcceptsEveryValidServerPortLikeOriginalAWK`: Ports 80,
  8080 und 65535 werden geladen; 0 und 65536 werden verworfen.
- `TestFlowSNITupleInvalidationIncludesNonTLSPortsLikeOriginalAWK`: prueft
  Conntrack-Invalidierung fuer TCP/8080.
- `TestAggregatorSNIMapPortAcceptanceMatchesShippedBusyBoxAWK` extrahiert und
  fuehrt die Originalfunktionen `load_sni_map()`, `clean_host()`,
  `is_ip_literal()` und `v6full()` unter BusyBox awk aus und vergleicht die
  tatsaechlichen Map-Zeilen mit Go.

Verifiziert fuer Go123:
- `go test -p 1 ./... -count=1 -timeout=300s`: PASS.
- `go vet ./...`: PASS.
- Fokussierte Race-Tests fuer SNI-Map-Parsing und Conntrack-Invalidierung: PASS.
- `make verify-layout`: PASS.
- `sh -n openwrt/trafficchart`: PASS; Init-Adapter Dateimodus 755.
- Statische CGO-freie Linux-Builds: amd64, arm64, armv7 und mipsle: PASS.
- BusyBox-AWK-Referenztest wurde tatsaechlich ausgefuehrt (BusyBox vorhanden).
- Vollstaendiger Race-Lauf und reale OpenWrt-/Qualcomm-NSS-Hardwaretests nicht
  ausgefuehrt. Keine vollstaendige funktionale 1:1-Abnahme behauptet.

Go123 ist ein weiterer Zwischenstand. Die Gesamtsystem-Paritaet bleibt offen.

---

## Go122 – Fallback-Portnamen strikt gegen BusyBox-AWK vereinheitlicht

Bei der Durchsicht der Aggregator-Labelpfade gab es zwei Go-Fallback-Implementierungen:
`labelengine.fbname()` war bereits an die AWK-Regel angelehnt, waehrend der
zusaetzliche `fallbackApp()`-Helfer eine kleinere, veraltete Porttabelle und
keine 32768-Grenze hatte. Der zweite Helfer wird im aktuellen Aggregator nicht
aufgerufen, war aber eine abweichende Implementierung derselben Semantik und
haette bei einer Wiederverwendung falsche Labels geliefert.

`fallbackApp()` delegiert jetzt an `fbname()`. Damit gelten fuer beide Pfade
dieselben Originalregeln: komplette `portname[]`-Tabelle aus
`trafficchart-agg`, `_`-zu-Leerzeichen-Normalisierung und `[proto/port]` nur
fuer unbekannte Ports unter 32768; ab 32768 wird `[proto]` verwendet. Der
Proxy-Attributionstest dokumentiert ausserdem korrekt, dass Port 50000 im
Original als `[tcp]` und nicht `[tcp/50000]` erscheint.

`TestFallbackNamesMatchOriginalBusyBoxAWK` liest `fbname()` und den
`portname[]`-Initialisierungsblock direkt aus dem mitgelieferten Original,
fuehrt sie unter BusyBox awk aus und vergleicht alle registrierten TCP-/UDP-
Ports sowie Grenzfaelle 0, 32767, 32768, 50000 und 65535 mit beiden Go-Helfern.

Diese Runde beseitigt eine latente Doppelimplementierung und erweitert die
AWK-Oracle-Abdeckung. Sie aendert den aktuell aktiven `fbname()`-Ergebnisweg
nicht und ist kein Nachweis der vollstaendigen Aggregator-Paritaet.

## Go121 – ESP/AH-Conntrack-Schluessel wie im Shell-Original (SPI statt CTA_ID)

Der Vergleich von `parse_pass()` in `traffic-chart_original/trafficchart-agg`
mit dem nativen Conntrack-Reader zeigte eine echte Identitaetsabweichung:
Das Shell-Original fuegt bei ESP/AH den ersten Texttoken `spi=...` aus der
Conntrack-Zeile an den Flow-Key an. Standard-ctnetlink liefert diesen procfs-
SPI-Token nicht. Go hatte deshalb `CTA_ID` als Ersatz in `Flow.ExtraID`
verwendet. Das trennt zwar Kernelobjekte, reproduziert aber nicht die
AWK-Tupelidentitaet und kann bei gleicher SPI-/Tuple-Wiederverwendung andere
Baselines erzeugen.

Der Linux-Reader ergaenzt ESP/AH-Eintraege jetzt aus derselben procfs-Quelle,
die das Shell-Original standardmaessig unter `/proc/net/nf_conntrack` liest.
`CT_FILE` wird wie in `${CT_FILE:-/proc/net/nf_conntrack}` ausgewertet,
inklusive unveraenderter nicht-leerer Environment-Werte. Ein fehlendes `CTA_ID`
verhindert die Dekodierung nicht mehr, weil die anschliessende Procfs-SPI-
Zuordnung die originale Identitaet liefert. Die Zuordnung nutzt
Protokoll, Original- und Reply-Adressen sowie Conntrack-Zone. Bei mehreren
Security Associations mit demselben Adresstupel werden beide Richtungs-
Paket-/Bytezaehler zur eindeutigen Zuordnung herangezogen. Fehlende oder
mehrdeutige Zuordnungen fuehren zu einem Snapshot-Fehler statt zu einer
spekulativen Identitaet. Die erste `spi=`-Angabe wird bytegetreu uebernommen,
entsprechend `match(line, /spi=[^ ]+/)` im AWK-Original.

Differential-/Regressionstests:
- `TestAnnotateSecurityAssociationSPIsMatchesLegacyAWKAndMultipleSAs` prueft
  zwei ESP-Flows mit identischem IP-Tupel und verschiedenen Zaehlern/SPI-Werten
  und gleicht den ersten SPI-Token gegen BusyBox awk ab.
- `TestAnnotateSecurityAssociationSPIsRejectsAmbiguousAndMissingMatches`
  prueft, dass nicht eindeutig zuordenbare Mehrfach-SAs nicht geraten werden.
- `TestParseProcSecurityAssociationUsesFirstSPIAndDefaultZone` prueft den
  ersten SPI-Token sowie das Shell-Default `zone=0`.
- `TestConntrackESPAHWithoutCTAIDCanBeDisambiguatedByProcfsSPI` beweist die
  Zuordnung fuer ESP und AH auch ohne `CTA_ID` direkt am Netlink-Decoder.
- `TestConntrackSPIKeySurvivesCTAIDChangeLikeLegacyTupleKey` prueft, dass ein
  neuer Kernelobjekt-Identifier bei gleicher SPI nicht den AWK-Flow-Key aendert.
- `TestConntrackProcFilePathMatchesShellDefaultExpansion` prueft `CT_FILE`
  einschliesslich whitespace-haltiger Werte.

Verifiziert fuer Go121:
- `go test -p 1 ./... -count=1 -timeout=240s`: PASS.
- `go vet ./...`: PASS.
- Fokussierter Race-Test fuer ESP/AH-Identitaet und Conntrack-Decoder: PASS.
- `make verify-layout`: PASS.
- `sh -n openwrt/trafficchart`: PASS.
- CGO-freie Linux-Builds: amd64, arm64 und armv7: PASS.
- Kein Hardwarebinary installiert oder auf OpenWrt/NSS-Hardware ausgefuehrt.

Go121 korrigiert diese konkrete ESP/AH-Schluesselabweichung. Die vollstaendige
funktionale 1:1-Paritaet des Gesamtsystems bleibt offen.

---

## Go120 – SNI-Fragmentverhalten wie im Shell-Original

Der direkte Vergleich mit `traffic-chart_original/trafficchart-sni` zeigte eine
Abweichung zwischen dem generischen nativen IP-Reassembler und dem Legacy-SNI-
Reader: `process_packet()` im Original verwirft IPv4-Pakete mit gesetztem MF-
Bit oder nicht-null Fragment-Offset. Bei IPv6 verwirft es jeden Fragment-
Extension-Header, einschliesslich eines atomaren Fragments (Offset 0, M=0).
Go hatte dagegen IPv4-/IPv6-Fragmente vor der SNI-Auswertung reassembliert und
konnte daraus `sni.map`-Eintraege lernen oder bestehende Eintraege verlaengern.

Der native Captureloop prueft jetzt das rohe IP-Paket vor der Reassemblierung
auf genau diese SNI-Ausschlussbedingungen. Fragmentierte Pakete bleiben fuer
den bestehenden DNS-Reassembler verfuegbar; sie werden aber nicht an den
SNI-Reader weitergereicht. IPv6-Hop-by-Hop-, Routing-, Destination-, Mobility-
und AH-Header werden wie im AWK-Pfad vor der Suche nach einem Fragment-Header
weiterverfolgt. Atomic Fragments werden ausdruecklich abgelehnt.

Differential-/Regressionstests:
- `TestSNIFragmentRejectionMatchesShippedBusyBoxAWK` fuehrt das unveraenderte
  `trafficchart-sni` unter BusyBox `ash` und BusyBox `awk` mit synthetischen
  `tcpdump -X`-Records aus. Unfragmentiertes IPv4 wird gelernt; IPv4-Erst- und
  Folgefragmente sowie IPv6-Atomic-Fragments werden verworfen.
- `TestNativeCaptureRejectsIPFragmentsForSNILikeLegacyReader` prueft den
  produktiven Dispatch: unfragmentiertes SNI wird gelernt, reassembliertes
  IPv4-SNI und IPv6-Atomic-SNI nicht.
- `TestLegacySNIFragmentGuardWalksIPv6ExtensionHeaders` prueft einen Fragment-
  Header hinter Destination Options.
- Die bestehenden DNS-Tests fuer IPv4-Fragmente, DNS-over-TCP-Fragmente und
  IPv6-Atomic-Fragments bleiben unveraendert bestanden; DNS-Reassemblierung
  wird durch diese Korrektur nicht eingeschraenkt.

Verifiziert fuer Go120:
- `go test -p 1 ./... -count=1 -timeout=240s`: PASS.
- `go vet ./...`: PASS.
- Fokussierte Race-Tests fuer SNI-Fragmentfilter und DNS-Reassemblierung: PASS.
- `make verify-layout`: PASS.
- `sh -n openwrt/trafficchart`: PASS.
- Kein neues Binary gebaut. Keine reale OpenWrt-/NSS-Hardwarevalidierung.

Go120 schliesst diese konkrete SNI-Fragmentabweichung. Die vollstaendige
funktionale 1:1-Paritaet des Gesamtsystems bleibt offen.

---

## Go119 – DNS_IFACE-Mischkonfiguration mit `any` wie im Shell-Original

Der direkte Vergleich von `parseCaptureInterfaces()` mit dem Parser in
`trafficchart-capture` zeigte eine zusaetzliche unnoetige Go-Einschraenkung:
Das Shell-Original akzeptiert `any` als normalen Interface-Listeneintrag und
verbietet nicht dessen Kombination mit benannten Interfaces. Bei mehr als
einem Eintrag wird `CAPTURE_DEVICE=any` gesetzt; die Paketfilterung bleibt auf
die konfigurierte IFACES-Liste beschraenkt. Go hatte `any,br-lan` zuvor als
ungueltig verworfen und still auf `br-lan` zurueckgesetzt.

`parseCaptureInterfaces()` akzeptiert diese Shell-gueltige Kombination jetzt.
Der bestehende Multi-Interface-Pfad verwendet weiterhin den globalen AF_PACKET-
Socket, wartet entsprechend der Shell-ODER-Bedingung auf mindestens ein
vorhandenes benanntes Interface und ermittelt Proxy-Adressen nur fuer die
benannten Interfaces. Das alleinige `any` behaelt seine bisherige Sonderregel
(keine Proxy-Adressliste).

Regressionen:
- `TestParseCaptureInterfaces` akzeptiert `any,br-lan`.
- `TestMixedAnyCaptureInterfacesMatchBusyBoxShellAndAvailability` prueft den
  tatsaechlichen Shell-Capturepfad mit BusyBox `ash` und vergleicht
  `CAPTURE_DEVICE=any` sowie die Interface-Verfuegbarkeit.
- `TestMixedAnyCaptureKeepsNamedInterfaceProxyAddresses` prueft die
  Proxy-Adressauswahl fuer `any` plus benanntes Interface.

Verifiziert fuer Go119:
- Fokussierte Capture-Regressionen: PASS.
- Vollstaendige Go-Testsuite und `go vet`: noch ausstehend.
- Race-, Cross-Build- und OpenWrt-/NSS-Hardwarevalidierung: noch ausstehend.

Go119 korrigiert diese konkrete DNS_IFACE-Abweichung. Es ist keine
vollstaendige funktionale 1:1-Abnahme des Gesamtsystems.

---

## Go118 – DNS-Regelpfad und Aufbewahrungsdauer wie im Shell-Original

Der Vergleich von `trafficchart-dns` mit `loadCaptureConfig()` hat zwei
weitere Abweichungen aufgedeckt:

1. `RULES_FILE` wird im Shell-Skript ausschliesslich ueber
   `RULES_FILE="${RULES_FILE:-/tmp/trafficchart-db/domains}"` gesetzt. Go hat
   zuvor zusaetzlich UCI `rules_file` gelesen und Environment-Werte getrimmt.
   `RulesFile` nutzt nun `shellDefaultEnv()`; UCI `rules_file` wird ignoriert.
2. `DNS_KEEP_HOURS` wird im Original mit `tc_cfg ... int` validiert und
   anschliessend begrenzt. Go verwendete zuvor `setting()` mit Trimming;
   `dnsKeepSeconds()` entfernte ebenfalls Whitespace. Jetzt nutzt der Loader
   `typedSetting(..., "int")`, und die Nachvalidierung trimmt nicht. Damit
   werden z.B. `" 72 "` und `"-1"` wie im Shell-Original auf 48 gesetzt,
   `0008` zu 8 normalisiert, `721`/`10000` auf 720 begrenzt und `0` belassen.

Die BusyBox-Differentialtests fuehren die originale `RULES_FILE`-Expansion
und `tc_cfg DNS_KEEP_HOURS 48 int` samt Shell-Grenzen aus. Zusaetzlich bleiben
die Go117-Tests fuer Apps, Capture, Hosts-IPv6 und LuCI-RPC enthalten.

Verifiziert fuer Go118:
- `go test -p 1 ./... -count=1 -timeout=180s`: PASS.
- `go vet ./...`: PASS.
- BusyBox-Shell-Differentialtests fuer sechs Pfad-/DNS-Konfigurationsfaelle: PASS.
- Fokussierte Race-Tests fuer diese Konfigurationspfade: PASS.
- `make verify-layout`: PASS.
- `sh -n openwrt/trafficchart`: PASS.
- Kein Binary gebaut. Keine reale OpenWrt-/NSS-Hardwarevalidierung.

Go118 schliesst diese beiden DNS-Konfigurationsabweichungen. Eine
vollstaendige funktionale 1:1-Abnahme des Gesamtsystems ist damit nicht
nachgewiesen.

---

## Go117 – OUT_DIR/TC_OUT_DIR wie in Apps-, Capture-, Hosts- und LuCI-Shell

Der Vergleich der tatsaechlichen Shell-Quellen zeigte vier weitere Pfad-
Abweichungen:

1. `trafficchart-apps` verwendet `OUT_DIR="${OUT_DIR:-/var/run/trafficchart}"`.
   Go entfernte zuvor Leerzeichen und las ersatzweise UCI `out_dir`. Der
   Apps-Worker verwendet jetzt `appsOutputDir()` mit `shellDefaultEnv()`.
2. `trafficchart-capture` setzt dieselbe Shell-Defaultexpansion. Go hat zuvor
   `setting("OUT_DIR", "out_dir", ...)` verwendet. Der Capture-Pfad ignoriert
   UCI `out_dir` jetzt und bewahrt jeden nicht-leeren Environment-Wert roh.
3. `trafficchart-hosts` expandiert `OUT_DIR` und danach
   `UNRESOLVED_FILE="${UNRESOLVED_FILE:-$OUT_DIR/unresolved_v6}"`. Go trimmt
   diese Werte nicht mehr; `unresolvedV6FilePath()` bildet beide Expansions ab.
4. `luci.trafficchart` setzt `OUT_DIR="${TC_OUT_DIR:-/var/run/trafficchart}"`.
   Der RPC-Adapter verwendet jetzt ausschliesslich `TC_OUT_DIR`, ohne vom
   Daemon-`OUT_DIR` zu erben oder Whitespace zu trimmen.

`outdir_shell_parity_test.go` fuehrt die jeweiligen Originalexpansionen mit
BusyBox `sh` aus und vergleicht Apps, Capture, Hosts-IPv6-Dateipfad und LuCI
RPC bytegenau. Die Tests decken unset, leer, normale sowie whitespace-haltige
Werte und den nicht vorhandenen UCI-Fallback ab.

Verifiziert fuer Go117:
- `go test -p 1 ./... -count=1 -timeout=180s`: PASS.
- `go vet ./...`: PASS.
- BusyBox-Shell-Differentialtests fuer alle vier Pfade: PASS.
- Fokussierte Race-Tests fuer die vier Pfade: PASS.
- `make verify-layout`: PASS.
- `sh -n openwrt/trafficchart`: PASS.
- Kein Binary gebaut. Keine reale OpenWrt-/NSS-Hardwarevalidierung.

Go117 schliesst diese vier konkreten Konfigurationsabweichungen. Die
Vollstaendigkeit der funktionalen 1:1-Paritaet des Gesamtsystems ist damit
noch nicht nachgewiesen.

---

## Go116 – OUT_DIR wie im Shell-Original in Aggregator und RDNS

Der weitere Vergleich zeigte, dass `OUT_DIR` im Shell-Original kein UCI-
Setting ist. `trafficchart-agg` und `trafficchart-rdns` verwenden beide nur
die Shell-Ersetzung `${OUT_DIR:-/var/run/trafficchart}`. Go hatte im
Aggregator zusaetzlich den nicht vorhandenen UCI-Schluessel `out_dir`
beruecksichtigt und Umgebungswerte mit `TrimSpace()` veraendert. Der Aggregator
und der RDNS-Worker verwenden jetzt dieselbe `shellDefaultEnv()`-Semantik:

- leer oder nicht gesetzt: `/var/run/trafficchart`;
- jeder nicht-leere Wert bleibt bytegetreu, einschliesslich Leerzeichen;
- UCI `out_dir` hat keinen Einfluss.

`TestLoadConfigOutputDirUsesOnlyRawShellEnvironmentOverride` belegt beide
Abweichungen: UCI `out_dir` wird ignoriert und ein gesetztes Environment-
Verzeichnis mit Leerzeichen bleibt unveraendert. Der RDNS-Worker nutzt denselben
Helper. Die vorherigen Go115-Korrekturen fuer `RDNS_NAMES` und `RDNS_SERVER`
bleiben enthalten.

Verifiziert fuer Go116: `go test -p 1 ./... -count=1 -timeout=180s`,
`go vet ./...`, fokussierte RDNS-Konfigurations-/Race-Tests,
`make verify-layout`, `sh -n openwrt/trafficchart` und erneute Tests aus dem
entpackten ZIP. Kein Binary gebaut. Keine reale OpenWrt-/NSS-Hardware-
validierung. Go116 schliesst diese konkreten Konfigurationsabweichungen; die
vollstaendige 1:1-Abnahme des Gesamtsystems bleibt offen.

---

## Go115 – RDNS-Worker- und Server-Konfiguration wie im Shell-Original

Der direkte Vergleich von `trafficchart-rdns` mit dem Go-Worker zeigte drei
Konfigurationsunterschiede:

1. Der Shell-Worker startet nur bei `RDNS_NAMES=1` (nach der
   `tc_cfg()`-Dezimalnormalisierung). Go verwendete `configIntFlag()` und
   startete dadurch auch bei `RDNS_NAMES=2`. Der RDNS-Worker nutzt jetzt eine
   eigene exakte `== "1"`-Pruefung. Die boolesche AWK-Wahrheit im Aggregator
   bleibt davon getrennt und weiterhin numerisch.
2. `RDNS_SERVER` ist ein `tc_cfg(..., text)`-Wert. Der Shell-Vertrag bewahrt
   explizite Environment-Overrides einschliesslich leerer und mit Leerzeichen
   versehener Werte. Go verwendete zuvor `env()`, das trimmt und bei leerem
   Override auf UCI zurueckfiel. Go verwendet jetzt `typedSetting()` mit
   unveraenderter Textsemantik.
3. Das Shell-Defaulting `OUT_DIR="${OUT_DIR:-/var/run/trafficchart}"` nimmt
   nur bei leerem/unset Wert den Standardpfad. Go verwendete zuvor `env()` und
   entfernte damit fuehrende/nachgestellte Leerzeichen. `rdnsOutputDir()` bildet
   jetzt die Shell-Ersetzung exakt nach.

Differential-/Regressionstests:
- `TestRDNSWorkerEnableMatchesShippedShellGuard` sourced das echte
  `trafficchart-common` unter BusyBox `sh`, fuehrt `tc_cfg RDNS_NAMES 1 int`
  aus und vergleicht sieben Werte inklusive `01`, `08`, `2` und einem
  ungueltigen Environment-Override.
- `TestRDNSServerTextSettingMatchesTCfgWithoutTrimming` vergleicht den
  unveraenderten Textwert direkt mit BusyBox `sh` fuer leere, gueltige,
  ungueltige sowie fuehrend/nachlaufend mit Leerzeichen versehene Werte.
- `TestRDNSOutputDirectoryMatchesShellDefaultExpansion` prueft leere,
  normale und whitespace-haltige Pfade.

Verifiziert fuer Go115: `go test -p 1 ./... -count=1 -timeout=180s`,
`go vet ./...`, fokussierter `go test -race` fuer RDNS-Zyklen und
Konfigurations-Differentialtests, `make verify-layout` und
`sh -n openwrt/trafficchart` bestanden. Kein Binary gebaut. Keine reale
OpenWrt-/NSS-Hardwarevalidierung. Go115 schliesst die hier beschriebenen
RDNS-Konfigurationsabweichungen; der vollstaendige System-Paritaetsnachweis
bleibt offen.

---

## Go114 – Multi-Interface-Capture und ATTR_PORTS wie im Shell-Original

Der direkte Vergleich mit `trafficchart-capture` zeigte drei weitere
Abweichungen im Capture-Konfigurationspfad:

1. Das Shell-Original akzeptiert fuer `ATTR_PORTS` ausschliesslich ASCII-
   Dezimalziffern. Go verwendete zuvor `strconv.Atoi()` ohne vorherige
   Zeichenpruefung und akzeptierte damit auch `+443`; dadurch konnte Go einen
   lokalen SNI-Proxy-Ausschluss aktivieren, den das Shell-Original verwirft.
2. Bei mehr als einem `DNS_IFACE` setzt das Shell-Original ausdruecklich
   `CAPTURE_DEVICE=any`. Go hatte stattdessen je einen AF_PACKET-Socket an
   jede konfigurierte Schnittstelle gebunden. Go verwendet jetzt einen
   einzelnen Socket mit ifindex 0 fuer `any` und fuer jede Multi-Interface-
   Konfiguration. Die lokale Proxy-Adressliste bleibt weiterhin auf die
   konfigurierten Namen beschraenkt, wie im Shell-Original.
3. `IFACE_AVAILABLE` wird im Shell-Hauptloop auf 1 gesetzt, sobald irgendein
   konfiguriertes Interface unter `SYSNET` existiert. Go wartete zuvor, bis alle
   vorhanden waren. Die Verfuegbarkeitspruefung spiegelt jetzt die ODER-
   Bedingung wider. Weil der Capturemodus in diesem Fall global `any` ist,
   nimmt der Zustandsfingerprint auch alle Interfaces auf.

Differential-/Regressionstests:
- `TestCaptureProxyPortValidationMatchesBusyBoxShell` fuehrt das Originalskript
  mit BusyBox `ash` aus und vergleicht `ATTR_PORTS=+443` mit Go.
- `TestMultipleCaptureInterfacesMatchBusyBoxShellAnyAndAvailability`
  prueft `CAPTURE_DEVICE=any` und die mindestens-ein-Interface-Regel direkt
  gegen BusyBox `ash`.
- `TestMultiInterfaceCaptureFingerprintIncludesAllInterfaceState` prueft,
  dass Aenderungen an weiteren Interfaces den Fingerprint aktualisieren.
- `TestCaptureProxyPorts` stellt sicher, dass Vorzeichen nicht akzeptiert
  werden und fuehrende Nullen weiterhin wie im Original normalisiert werden.

Verifiziert fuer Go114: `go test -p 1 ./... -count=1 -timeout=120s`,
`go vet ./...`, fokussierter `go test -race`-Lauf der Capture-/Proxy-/BPF-
Regressionen, `make verify-layout` und `sh -n openwrt/trafficchart` bestanden.
Die Shell-Differentialtests nutzen BusyBox `ash`. Kein Binary gebaut. Eine
reale OpenWrt-/NSS-Hardwarevalidierung ist nicht erfolgt. Go114 schliesst die
beschriebenen Capture-Abweichungen, nicht die vollstaendige 1:1-Abnahme.

---

## Go113 – AWK RATE_K-/lagk-Ratenring und Poll-Zeitbasis

Der direkte Vergleich von `rates_update()`/`tc_update()` im originalen
`trafficchart-agg` mit `rates.go` zeigte eine strukturelle Abweichung: Go suchte
bisher den letzten Snapshot vor `now-window`; AWK berechnet dagegen
`lag = int(win / dtp + 0.5)`, liest genau den Ring-Slot `rn-lag` und verwendet
bis zur gefuellten Lag-Laenge die Null-Baseline `rt_t0`. Bei adaptiven oder
verspaeteten Polls sind diese Auswahlregeln nicht gleich.

Go verwendet jetzt dieselbe einmalig beim Start berechnete `RATE_K`-Groesse
(`int(RATE_WIN_MAX / INTERVAL + 0.5) + 2`, mindestens vier), dieselbe
BusyBox-`int()`-Rundung und die tatsaechliche Start-zu-Start-Pollzeit `dtp`.
Der erste aeussere Poll behaelt das konfigurierte `INTERVAL`; danach wird `dtp`
bei jedem Poll aktualisiert, auch bei einem fehlgeschlagenen Conntrack-Read und
ohne eine kuenstliche 60-Sekunden-Kappung fuer die Raten-Lag-Berechnung.

Die Entity-Raten verwenden den AWK-Nullursprung bis `rn > lag` und danach exakt
den Sample `rn-lag`. Der Zeitstempel wird auf den Shell-Zeitpunkt
`tn=(t0+uptime_nach_parse_pass)/2` gesetzt (`TCResult.AccountingAt`). Die
TC-Raten zaehlen ausschliesslich gepaarte RX/TX-Samples, verwenden denselben
`RATE_K`-/`lagk()`-Ring und behalten bei partiellen Samples die zuletzt
berechneten Raten. `sync_track()` aendert `win_eff` erst nach der aktuellen
Ratenberechnung; das neue adaptive Fenster wird erst im naechsten Poll benutzt.

Der History-Reset setzt wie `hist_reset()` den Entity-Ratenring und `rn` zurueck,
laesst aber den TC-Ratenring, `tc_rn`, dessen Nullursprung und die kumulativen
TC-Zaehler bestehen. `dtp` und der aeussere Pollzaehler bleiben ebenfalls
bestehen.

Neue Regressionen:
- `TestRateRingSizeAndLagMatchBusyBoxAWK`
- `TestEntityRatesUseAWKSampleLagRatherThanTimestampThreshold`
- `TestEntityRateRingUsesZeroOriginUntilLagIsFilled`
- `TestTCRatesUsePairedAWKRateRingSamples`
- `TestAdaptiveWindowChangeAppliesAfterCurrentTCRateLikeAWK`
- `TestHistoryResetKeepsTCByteRateRingLikeAWK`
- `TestFirstOuterPollKeepsConfiguredDTPLikeAWK`
- `TestEntityRateRingUsesAWKAccountingMidpoint`
- `TestPollIntervalForRateLagIsNotCappedAtSixtySeconds`

Die bestehenden Proxy-Reattributions- und Device-Identity-Tests laufen weiter
gegen den begrenzten Ring; verspätete Proxy-Zuordnungen aktualisieren weiterhin
die gespeicherten Samples der letzten `RATE_K` Polls.

Verifiziert fuer Go113: `go test -p 1 ./... -count=1 -timeout=120s`,
`go vet ./...`, fokussierter `go test -race` fuer die neuen Ring-/TC-/Reset-
Regressionen, `make verify-layout` und `sh -n ../openwrt/trafficchart`
bestanden. Kein Binary gebaut. Keine reale OpenWrt-/NSS-Hardwarevalidierung.
Die hier genannten Ratenpfade sind an die Shell-Referenz angeglichen; dies ist
keine vollstaendige 1:1-Abnahme des Gesamtsystems.

---

## Go109 – Tooltip-GC-Pollgrenzen vor time.Duration-Saettigung nach AWK-int() konvertieren

Der direkte BusyBox-Vergleich zeigte eine Abweichung bei grossen endlichen
`TBL_IDLE_LONG`-/`TBL_IDLE_SHORT`-Werten. Das Shell-Original berechnet
`int(TBL_IDLE_LONG / INTERVAL) + 5`,
`int(TBL_IDLE_SHORT / INTERVAL) + 5` und
`int(TBL_IDLE_SHORT / 5 / INTERVAL) + 2` direkt aus AWK-Zahlen. Go konvertierte
die Sekundenwerte zuvor erst in `time.Duration`. Bei Werten jenseits von etwa
292 Jahren wurde dadurch auf `MaxInt64` Nanosekunden gesaettigt und eine viel
kleinere positive Pollgrenze erzeugt. BusyBox kann dagegen Werte bis zur
nativen `long`-Grenze als Pollzahlen erhalten; bei noch groesseren Werten gibt
`int()` `LONG_MIN` zurueck, wodurch die Schwelle effektiv null wird.

Go berechnet diese drei Pollgrenzen jetzt mit `busyBoxAWKInt()` direkt auf dem
urspruenglichen Floatwert. Host-GC und History-Relation-GC verwenden dieselben
expliziten Startzeit-Schwellen. Die `time.Duration`-Felder bleiben fuer
zeitbasierte Fallbacks und API-Kompatibilitaet erhalten.

Neuer Differentialtest `TestTooltipIdlePollThresholdsUseAWKIntBeforeDurationSaturation`
vergleicht mit BusyBox-AWK die Werte `1e12`, `1e30`, `inf`, `nan` und `-2` und
prueft danach `LoadConfig`, Host-GC und History-Relation-GC.

Verifiziert fuer Go109: `go test -p 1 ./... -count=1 -timeout=240s`,
`go vet ./...`, fokussierter `go test -race`, `make verify-layout` und
`sh -n ../openwrt/trafficchart` bestanden. Kein Binary gebaut. Dies schliesst
die hier genannte Konvertierungsabweichung, nicht die vollstaendige 1:1-Abnahme.

---

## Go108 – BusyBox-strtod-, NaN- und Infinity-Semantik in Laufzeitpfaden

Der numerische Konfigurationspfad wurde gegen das auf OpenWrt verwendete
BusyBox-awk abgeglichen. `awkNumeric()` uebernimmt jetzt die von `strtod()`
akzeptierten Praefixe einschliesslich `inf`, `infinity`, `nan(payload)`,
hexadezimalen Zahlen sowie Ueber-/Unterlauf. Nicht-endliche Werte werden nicht
mehr pauschal als `0` behandelt.

Die BusyBox-Vergleichsoperatoren `<` und `<=` sind in den betroffenen AWK-
Pfaden als Negation von `>=` bzw. `>` nachgebildet. Das wirkt sich unter
anderem auf adaptive Polling-Grenzen, APP_HOLD/GONE_GRACE/BIRTH_MAX,
History-Bucket-Grenzen und die L2-Link-Kalibrierung aus. Die Kandidaten-
Sortierung fuer `L2_CANDIDATES` folgt der originalen AWK-Einfuegesortierung;
NaN-Werte werden damit nicht durch eine Go-Gesamtsortierung an den Anfang
verschoben. Die Statusausgabe fuer nicht-endliches `INTERVAL_MAX` behaelt die
BusyBox-`printf("%d")`-Darstellung.

`CAL_KEEP` und `HM_KEEP` verwenden keine kuenstliche 1<<20-Obergrenze mehr.
Der interne Ring startet weiterhin erst bei Bedarf mit Beobachtungen; fuer
Werte ausserhalb des Go-Indexbereichs wird nur der darstellbare Indexbereich
verwendet, ohne eine riesige Slice-Kapazitaet vorab zu allozieren.

Regressionen und direkte BusyBox-Referenzen:
- `TestNaNHelperComparisonTruthTableMatchesBusyBox`
- `TestBusyBoxNaNThresholdsMatchAppHoldAndGoneGrace`
- `TestHistoryBucketKeysClampNaNLikeBusyBoxAwk`
- `TestLinkCalibrationNaNThresholdsMatchBusyBox`
- `TestLoadConfigPreservesNaNHistoryAndHoldSettings`
- `TestAWKRingSizeDoesNotAddAnArbitraryCapacityCeiling`
- `TestAttrNaNLoopLimitsMatchBusyBoxAWK`
- Bestehende BusyBox-Differentialtests fuer tie order und Attribution bleiben aktiv.

Verifiziert fuer Go108: `go test -p 1 ./... -count=1 -timeout=240s`,
`go vet ./...`, fokussierter `go test -race`-Lauf der neuen Non-Finite- und
Attribution-Regressionen, `make verify-layout` sowie
`sh -n ../openwrt/trafficchart` bestanden. Es wurde kein Binary gebaut.
Diese Korrekturen schliessen die hier genannten Zahlen-/Vergleichsfaelle; sie
sind keine vollstaendige 1:1-Abnahme des Gesamtsystems.

---

## Go107 – TCP-Tuple-Reuse: AWK-Reset-Semantik fuer fallende Counter

Beim direkten Vergleich von `parse_pass()` in `trafficchart-agg` mit
`Aggregator.PollWithWiFi()` wurde eine Abweichung im Counter-Reset-Pfad
gefunden. Das AWK-Original behandelt sowohl einen TCP-State-Wechsel aus
`TIME_WAIT`/`CLOSE`/`CLOSE_WAIT`/`FIN_WAIT`/`LAST_ACK` zurueck in einen aktiven
State als auch einen Counter-Ruecksprung unterhalb `BIRTH_MAX` als neue
Tuple-Inkarnation. In diesen Faellen setzt AWK `d1`, `d2`, `q1`, `q2` auf die
aktuellen Zaehler und klemmt sie danach nicht mehr gegen die alte Verbindung.

Go setzte die aktuellen Zaehler zunaechst ebenfalls als neue Deltas, fuehrte
anschliessend aber den allgemeinen Ruecksprung-Clamp aus. Damit wurden bei
einem typischen wiederverwendeten 5-Tuple mit kleineren neuen Zaehlern alle
ruecklaeufigen Richtungen wieder auf null gesetzt. Go behandelt das jetzt wie
AWK: der Clamp laeuft nur noch, wenn kein Reset auf die aktuelle Verbindung
erfolgt ist. Bei grossen weiterlaufenden Flows oberhalb `BIRTH_MAX` bleiben
positive Deltas erhalten und ausschliesslich ruecklaeufige Komponenten werden
weiterhin auf null begrenzt.

Regressionen:
- `TestClosingToActiveTCPStateWithLowerCountersCountsNewConnection`
- `TestSmallTCPFlowCounterRollbackCountsNewConnectionWithoutStateChange`
- Bestehende `TestLongFlowCounterRollbackKeepsPositiveDirectionDelta` und
  `TestClosingToActiveTCPStateForcesLargeFlowReset`

Der neue Test wurde auch gegen die vorherige Go106-Logik ausgefuehrt und
reproduzierte dort den Fehler: 0 statt 3.000 Byte Reply-Delta.

Verifiziert nach Go107-Aenderung: `go test -p 1 ./... -count=1 -timeout=240s`,
`go vet ./...`, fokussierter `go test -race`-Lauf der Reset-Regressionen,
`make verify-layout` und `sh -n ../openwrt/trafficchart` bestanden. Es wurde
kein Binary gebaut. Weitere Aggregator-Differentialfaelle sowie reale
OpenWrt-/NSS-Hardwarevalidierung bleiben offen; dies ist keine vollstaendige
1:1-Abnahme.

---

## Go106 – Conntrack-GONE-SWEEP gegen AWK-Generationen und kurze Dumps abgesichert

Der Go-Aggregator folgt jetzt den zwei Schutzbedingungen aus `parse_pass()` im
mitgelieferten `trafficchart-agg`:

1. Ein Flow-Baseline-Eintrag wird erst entfernt, wenn sowohl
   `awkPoll - LastSeenPoll > 3` als auch `now - LastSeen > GONE_GRACE * INTERVAL`
   gelten. Die Generationsnummer wird bei jedem äußeren Poll fortgeschrieben,
   auch wenn `parse_pass()` wegen eines fehlgeschlagenen Conntrack-Lesevorgangs
   vorzeitig zurückkehrt; ein solcher fehlgeschlagener Lauf aktualisiert aber
   nicht `gen[key]` und führt keinen GONE-Sweep aus.
2. Wenn der vorherige erfolgreiche Pass mehr als 50 Flows enthielt und der
   aktuelle Pass weniger als die Hälfte davon sieht, wird der komplette
   Baseline-Löschlauf für genau diesen Pass übersprungen. Das schützt vor einem
   partiellen `/proc`-/Conntrack-Read, der sonst beim nächsten Wiederauftauchen
   bereits vorhandene Zähler erneut als neue Verbindung verbuchen könnte.

`flowBaseline.LastSeenPoll` bildet dafür AWK-`gen[key]` ab;
`Aggregator.lastParsedFlowCount` bildet das vorherige AWK-`nflows` ab. Die
Regeln gelten auch für den Fast-Path; unveränderte, gezählte Flows frischen ihre
Generation wie im AWK-Original auf.

Regressionen:
- `TestGoneSweepRequiresBothAWKGenerationAndElapsedThresholds`
- `TestGoneSweepGenerationIncludesFailedOuterPolls`
- `TestGoneSweepProtectsBaselinesAfterShortConntrackRead`
- Aktualisiert: `TestGoneSweepPendingRouterFlowIsNotAddedToProxyPool`

Verifiziert nach Go106-Änderung: `go test -p 1 ./... -count=1`, gezielte
`go test -race`-Läufe der GONE-SWEEP-Regressionen, `go vet ./...`,
`make verify-layout` und `sh -n ../openwrt/trafficchart` bestanden. Es wurde
kein Binary gebaut. Dies schließt die genannten GONE-SWEEP-Abweichungen, ist
aber keine vollständige 1:1-Abnahme des Gesamtsystems.

---

## Go105 – Domain-Updater-CLI und Sperrdatei an Shell-Semantik angeglichen

Der Domain-Updater übernimmt jetzt drei bislang abweichende Shell-Verhaltensweisen:

1. Die PID-/Prozessprüfung der bestehenden Lock-Markierung erkennt den alten
   `trafficchart-domains-update`-Prozess nur als vollständiges Kommandozeilen-
   Token (oder als Pfad mit diesem Basisnamen). Die Go-Daemon-Form wird nur bei
   exaktem `trafficchartd`-Executable und exaktem `domains-update`-Subcommand
   akzeptiert. Ähnlich benannte Fremdprozesse blockieren keine Updates mehr.
2. `bound_days()` ist byte-/zeichengetreu nachgebildet: ausschließlich ASCII-
   Ziffern, führende Nullen vor der Längenbegrenzung entfernen, Werte 1–3650
   akzeptieren und bei Leerzeichen, Vorzeichen, Null oder ungültigem Bereich
   auf 7 Tage zurückfallen.
3. `--watch` verwendet wie das Shell-Original nur das zweite Positionsargument;
   weitere Argumente werden ignoriert.

Der Domain-Parser-Differentialtest verwendet bevorzugt BusyBox `awk`, also den
AWK-Typ der OpenWrt-Zielumgebung, statt ausschließlich das Host-`awk`. Die drei
mitgelieferten YAML-Referenz-Fixtures stimmen bytegenau mit den extrahierten
`p1.awk`-/`agg.awk`-/`re.awk`-Stufen des Originalskripts überein.

Verifiziert: vollständiges `internal/traffic`-Paket, vollständiges
`cmd/trafficchartd`-Paket (separat ausgeführt), `go vet ./...` und
`make verify-layout`. Das ist ein gezielter Portierungsschritt; vollständige
Anwendungsparität und reale OpenWrt-/NSS-Hardwarevalidierung sind damit nicht
behauptet.

---

## Go104 – Laufzeit-WAN-Auflösung und TC-Discovery-Priorität

Go104 schließt zwei weitere Abweichungen zu den Shell-Referenzen:

1. `tc_dev_of()` und `tc_ppe_port_for_iface()` lesen logische Interfaces aus
   dem aktuellen `ubus network.interface.<name> status` statt Geräte aus
   statischem `/etc/config/network` abzuleiten. `tc_dev_of()` bevorzugt
   `l3_device` vor `device`; die PPE-Port-Suche prüft `device` vor
   `l3_device`, wie die beiden Shell-Funktionen.
2. Die WAN-Ermittlung folgt wieder der Priorität von `tc_resolve()`: Ein
   aufgelöstes `wan_dev` hat Vorrang. NSS-Root-Shaper und generische
   ingress/clsact-Redirects werden nur als alternative Discovery verwendet,
   wenn kein konfiguriertes WAN aufgelöst werden konnte. Zuvor konnte Go
   unabhängige Redirect-Interfaces zusätzlich zu einem expliziten WAN als
   weitere WANs aufnehmen.

Der TC-Topologiefingerprint berücksichtigt außerdem keine statische
`/etc/config/network`-Datei mehr als zusätzliche Cache-Invalidierungsquelle;
die Shell-Referenz prüft hier die Traffic-Chart-Konfiguration sowie Laufzeit-
und Kernelzustand.

Die IPv6-Prefix-Ermittlung verwendet ebenfalls ausschließlich Default-Routen,
explizite `wan_dev`-Tokens und aktive `ubus`-Laufzeitwerte. Statische, inaktive
UCI-Geräte dürfen LAN-GUA-Routen nicht aus der Prefixliste entfernen.

Regressionen:
- `TestTCResolveConfiguredWANHasPriorityOverOtherShapedInterfaces`
- `TestTCResolutionCacheIgnoresStaticLogicalWANDeviceChanges`
- `TestDevlinkUplinkDoesNotInferPPPoEWANFromStaticUCI`
- Shell-vs-Go-Differentialtest für `trafficchart-v6prefixes`

Verifiziert in diesem Arbeitsstand: gezielte TC-/WAN-/IPv6-Tests, `go vet
./...` und `make verify-layout` bestanden. `go test -p 1 ./... -count=1`
überschritt in dieser Umgebung das 6-Minuten-Zeitlimit und wird ausdrücklich
nicht als bestanden ausgewiesen. Es wurde kein neues Binary gebaut.

Go104 ist ein weiterer Quellcode-Portierungsschritt, keine vollständige
1:1-Abnahme.

---

## Go103 – getrennte WAN-Geräteraten bei aktivem WLAN

Der Aggregator führt jetzt die AWK-Zähler `dib_rt`/`dob_rt` separat von den
sichtbaren kumulativen Gerätesummen. `dev_add()` aktualisiert die WAN-Zähler
bei jedem Conntrack-Delta, auch wenn eine aktive WLAN-Station ihre sichtbaren
Gerätesummen aus nl80211-Peer-Zählern bezieht. `rates_update()` verwendet genau
diese WAN-Zähler; WLAN-interner Verkehr wird deshalb nicht mehr fälschlich als
WAN-Geräterate ausgegeben.

Die Trennung bleibt bei verzögerter Proxy-Zuordnung erhalten: WAN-Bytes werden
zwischen Router und Client umgebucht, während die sichtbaren kumulativen
Gerätesummen weiterhin nur den verkabelten/Conntrack-Anteil übernehmen. Beim
Zusammenführen einer Geräteidentität werden sowohl die laufenden WAN-Zähler als
auch die gespeicherten Rate-Snapshots einschließlich ihrer gebrochenen
Restanteile exakt addiert.

Der Differentialtest extrahiert `dev_add()` direkt aus dem mitgelieferten
`trafficchart-agg` und führt ihn mit BusyBox-AWK aus. Das WLAN-Szenario prüft
anschließend dieselben WAN-Raten im Go-Aggregator (250 B/s inbound, 500 B/s
outbound), getrennt von 400/300 Byte Peer-Summen. Zusätzliche Regressionen
prüfen Proxy-Umbuchung, Geräteidentitäts-Merge und Fractional-Reste.

Verifiziert: `go test -p 1 ./... -count=1` (beide Go-Pakete), fokussierter
Race-Lauf, `go vet ./...` und `make verify-layout` bestanden. Ein früherer
Terminal-Aufruf wurde vor dem Ende abgebrochen; der erneute vollständige Lauf
endete erfolgreich. Reale OpenWrt-/NSS-Hardwaretests und weitere
Aggregatordifferentialfälle bleiben offen. Go103 ist keine vollständige
1:1-Abnahme.

---

## Go102 – Host-v6full- und IPv6-Hostrouten-Parität

Der Hosthelper verwendet jetzt einen String-zu-String-Port von `v6full()` aus
`trafficchart-hosts` statt `netip.ParseAddr`. Das ist wichtig, weil das AWK-
Original nicht strikt validiert: IPv4-mapped-IPv6 bleibt IPv6, IPv4-Dotted-Tails
werden in zwei Hextets umgerechnet, ungültige Texte ohne Doppelpunkt werden
unverändert weitergereicht und fehlerhafte IPv6-Texte folgen der ursprünglichen
Lowercase-/Split-/Padding-Semantik. Die allgemeine `canonicalIP()`-Funktion
bleibt fuer generische SNI-/Proxy-/Helper-Eingaben strikt und mappt
IPv4-mapped-Adressen auf IPv4. DNS verwendet seit Go154 die separate
`canonicalDNSIP()`-Normalisierung nach `trafficchart-dns:v6full()`; ctnetlink-
IPv6-Tupel und Procfs-ESP/AH-Identitaeten behalten ihre 128-Bit-Familie. Der
Differentialtest prueft diese getrennten Schluesselraeume gegen die jeweiligen
Shell-/Wire-Referenzen.

Der IPv6-LAN-Prefix-Port übernimmt jetzt außerdem die Route-Token-Semantik von
`trafficchart-v6prefixes`: Eine Route ohne `/Maske` wird als `/128` behandelt,
Masken größer als 128 werden auf 128 begrenzt und Masken kleiner/gleich 0
werden verworfen. Dadurch gehen gültige IPv6-Hostrouten ohne explizites Präfix
nicht mehr verloren.

Verifiziert: `go test -p 1 ./... -count=1`, `go vet ./...`,
`make verify-layout` sowie ein fokussierter Race-Lauf der Hosthelper-/Prefix-
Regressionen bestanden. Die parallele Variante `go test ./... -count=1`
erreichte das lokale Zeitlimit; der serielle vollständige Testlauf war
erfolgreich. In diesem Schritt wurde bewusst kein neues Binary gebaut.

Weiter offen: vollständige externe Aggregator-AWK-Seed-Parität sowie reale
OpenWrt-/NSS-Runtime- und Hardwaretests. Go102 ist keine vollständige
1:1-Abnahme.

---

## Go101 – odhcpd-Lease-Parität mit jshn-Array-Semantik

Der Go-Hosthelper bildet jetzt die tatsächlichen `json_is_a`-Schleifen aus
`trafficchart-hosts` nach. Nicht-Objekt-Einträge in `device` werden wie beim
Shell-Original übersprungen. Ein Nicht-Objekt in `leases` oder `ipv6-addr`
beendet nur die jeweilige Array-Schleife; bereits verarbeitete Einträge bleiben
erhalten und nachfolgende Interfaces werden weiter gelesen. Die vorherige
Go-Implementierung konnte solche gültigen JSON-Snapshots wegen eines
`[]struct`-Typfehlers vollständig verwerfen.

Regressionstests decken IPv4-Leases, IPv6-Leases, die verschachtelte
`ipv6-addr`-Liste, den Abbruch am ersten Nicht-Objekt sowie die Fortsetzung mit
späteren Interfaces ab. Verifiziert: Host-/odhcpd-Tests, fokussierter Race-Lauf,
`go vet ./...`, `make verify-layout` und ein statischer CGO-freier Linux/amd64-
Build. Die vollständige Testsuite und die übrigen Architektur-Cross-Builds
werden mit diesem Schritt nicht als bestanden ausgewiesen. Die getrennt
bekannte IPv4-mapped-IPv6-Textabweichung sowie externe Aggregator-Seeds und
reale OpenWrt-/NSS-Hardwaretests bleiben offen.

Release-Binary: `go/build-go101/trafficchartd-linux-amd64`.

---

## Go100 – BusyBox-AWK-Differentialtest fuer die komplette Top-25-Auswahl

Der Go99-Stand hatte Hash-Walk und Sortierung mit getrennten Regressionstests
abgedeckt. Go100 verbindet beide Schritte in einem reproduzierbaren
Differentialtest: 180 Flow-Keys werden in BusyBox-AWK und im Go-Modell
aufgebaut, mehrere Keys werden geloescht und erneut eingefuegt, danach werden
Scores mit absichtlichen Gleichstaenden vergeben und die originale
Top-25-Insertion (`sc > tsc[nt]`, Verschiebung nur bei strikt kleinerem
Vorgaengerscore) direkt gegen `Aggregator.sortTopFlows()` verglichen.
Die Auswahl und Reihenfolge stimmen bytegenau ueberein.

Verifiziert: `go test ./internal/traffic -count=1`, fokussierter Race-Test fuer
Top-Flows/BusyBox-Hash-Walk, `go vet ./...`, `make verify-layout` sowie statische
CGO-freie Cross-Builds fuer amd64, arm64, armv7 und mipsle-softfloat.
`go test ./... -count=1` ueberschritt weiterhin das lokale Zeitlimit und wird
nicht als bestanden ausgewiesen. Externe vollstaendige Conntrack-Seed-Suiten
sowie reale OpenWrt-/NSS-Hardwaretests bleiben offen.

Release-Binaries: `go/build-go100/`.

---

## Go99-Ergaenzung

Die Gleichstandsreihenfolge in `top_flows` wird jetzt nicht mehr aus der
Conntrack-Eingabereihenfolge abgeleitet. Das AWK-Original laeuft ueber
`for (k in fact)`; BusyBox awk liefert dabei die persistente Hash-Tabellen-
Traversalreihenfolge. Go fuehrt dafuer jetzt ein BusyBox-kompatibles
`flowAWKOrder`-Array und verwendet dessen Hash-Walk-Rang als Tie-Breaker.

Die Fakt-Array-Lebensdauer wird an den relevanten Stellen gespiegelt: aktive
Flows werden eingefuegt, Flows unter 32 B/s entfernt und beim Flow-Drop geloescht.
Bei spaeterer Reaktivierung wird ein Flow erneut eingefuegt. Dadurch werden auch
Hash-Rebuilds und die daraus folgende Bucket-/Chain-Reihenfolge beruecksichtigt.

Regressionstests pruefen, dass Gleichstaende dem BusyBox-Hash-Walk statt einer
absichtlich umgekehrten Conntrack-Reihenfolge folgen, sowie das Entfernen unter
32 B/s. Verifiziert: gezielte Top-Flow-Tests, `go vet ./...`,
`make verify-layout` und statische Cross-Builds fuer amd64, arm64, armv7 und
mipsle-softfloat. `go test ./... -count=1` ueberschritt das lokale Zeitlimit und
wird nicht als bestanden ausgewiesen.

Die Paritaet ist damit gezielter verbessert, aber noch nicht vollstaendig
bewiesen: externe Differentialtests gegen BusyBox awk mit reproduzierbaren
Conntrack-Seeds sowie reale OpenWrt-/NSS-Hardwaretests bleiben offen.

---

## Go98-Ergänzung

Die Top-25-Flow-Sortierung verwendet jetzt eine stabile Sortierung. Das
Original fügt einen Flow nur dann vor einen vorhandenen Eintrag ein, wenn sein
Score (`in_bps + out_bps`) strikt größer ist. Bei identischen Scores bleibt
damit die Reihenfolge der `for (k in fact)`-Traversal erhalten. Go verwendete
bisher `sort.Slice`, dessen instabile Sortierung gleich bewertete Flows
umordnen konnte; an der 25er-Grenze konnte dadurch ein anderer Flow in
`top_flows` erscheinen. `sort.SliceStable` erhält nun die Eingabereihenfolge
und hält `flowKeys`/`flowIDs` synchron zu den Flow-Zeilen. Regressionstests
prüfen 30 gleich bewertete Flows an der Top-25-Grenze sowie die Rangfolge
gegenüber einem höher bewerteten Flow.

Verifiziert: gezielte Top-Flow-Regressionstests bestanden. Der vollständige
`go test ./... -count=1`-Lauf überschritt das lokale Zeitlimit und wird nicht
als bestanden ausgewiesen. Die stabile Sortierung beseitigt das zufällige
Umsortieren innerhalb der Go-Eingabereihenfolge; sie beweist noch keine
identische BusyBox-AWK-Hash-Traversalreihenfolge bei Score-Gleichständen.
Externe Aggregator-Referenz-Seeds und reale OpenWrt-/NSS-Hardwaretests bleiben
offen.

---

## Go97-Ergänzung

Der gemeinsame DNS-Wire-Namensdecoder wurde gegen zwei ungültige, aber zuvor
akzeptierte Randfälle gehärtet:

- **Vorwärts-Kompressionszeiger:** DNS-Kompressionszeiger müssen auf bereits
  vorher im Paket aufgetretene Bytes verweisen. Der Decoder akzeptierte bisher
  auch einen Vorwärtszeiger, sofern die Zielbytes zufällig einen gültigen Namen
  ergaben. Er verwirft solche Antworten jetzt als fehlerhaft.
- **Root-Label in der Namenslänge:** Die maximale DNS-Namenslänge von 255 Oktett
  umfasst auch das abschließende Root-Label. Der Decoder zählte bisher nur die
  Nicht-Root-Labels und konnte so einen 256-Oktett-Namen akzeptieren. Die Grenze
  wird jetzt einschließlich Root-Oktett geprüft.

Regressionstests prüfen beide Fälle; der vorhandene Test für gültige, rückwärts
komprimierte CNAME-RDATA bleibt Teil des fokussierten Testlaufs.

Verifiziert: `gofmt`, `go test ./... -count=1`, `go vet ./...`, fokussierter
Race-Lauf der DNS-/RDNS-Tests, Cross-Builds für amd64/arm64/armv7/mipsle-softfloat
und `make verify-layout` bestanden. Der vollständige Race-Lauf überschritt das
Zeitlimit und wird nicht als bestanden ausgewiesen. Go97 ist weiterhin keine
vollständige 1:1-Abnahme.

---

## Go96-Ergänzung

Der weitergehende Lauf der mitgelieferten `trafficchart-rdns`-Referenztests hat
zwei konkrete Abweichungen offengelegt und behoben:

- **IPv4-mapped IPv6 (`::ffff:a.b.c.d`):** `net.Resolver.LookupAddr()` verwendet
  intern `net.IP.To4()` und erzeugt für eine IPv4-mapped IPv6-Adresse deshalb
  einen `in-addr.arpa`- statt des vom Shell-Original über `dig -x`/`drill -x`
  angesprochenen IPv6-`ip6.arpa`-Namens. Der Go-RDNS-Pfad erstellt jetzt für
  alle Adressfamilien den Reverse-Owner selbst und sendet eine DNS-Wire-Query
  über den konfigurierten Resolver oder die Nameserver aus `/etc/resolv.conf`.
  IPv4-mapped IPv6 bleibt dabei ein vollständiger 32-Nibble-`ip6.arpa`-Name;
  normale IPv4-Adressen verwenden `in-addr.arpa`, native IPv6-Adressen ebenfalls
  `ip6.arpa`. Der direkte DNS-Pfad vermeidet außerdem NSS-/`/etc/hosts`-Treffer,
  die `LookupAddr` gegenüber den Shell-Tools zusätzlich hätte liefern können.
  Abgeschnittene UDP-Antworten werden über TCP wiederholt; Transaktions-ID,
  Frage, PTR-RDATA-Grenze und DNS-Status werden validiert.
- **AWK-`$1`-Feldtrennung:** Der bisherige Go-Helfer behandelte CR, VT und FF als
  Trennzeichen. BusyBox-AWKs besonderes Standard-`FS=" "` trennt innerhalb
  eines Records aber nur an Leerzeichen und Tabs; CR/VT/FF bleiben Teil des
  Feldes. Damit werden die entsprechenden ungültigen PTR-Antworten jetzt wie
  im Original verworfen.

Die Tests vergleichen `rdns.map` weiter byteweise mit dem Originalskript,
nehmen IPv4-mapped IPv6 in den Request-/Cache-Zyklus auf, prüfen den exakten
IPv6-Reverse-Namen, eine erfolgreiche PTR-Auflösung über einen lokalen DNS-
Server sowie UDP-Truncation mit TCP-Wiederholung. Die `$1`-Tests decken Space,
Tab, CR, VT und FF ab.

Verifiziert: alle RDNS-Referenztests und neue lokale DNS-Integrationstests
bestanden. Der vollständige interne Paketlauf überschritt das lokale
Ausführungszeitlimit. Der letzte sichtbare Testname erlaubt keine belastbare
Zuordnung der Ursache; daraus wird kein bestandener Gesamttest abgeleitet.
Die RDNS-Tests sind separat und gezielt erfolgreich gelaufen; vollständige
Paket- und Zielprüfungen sind weiterhin separat auszuweisen.

Die echte `dig`-/`drill`-/`nslookup`-Implementierung und resolver-/NSS-Verhalten
auf OpenWrt sind noch nicht vollständig gegen reale Zielsysteme differenziert.
Externe Aggregator-Referenz-Seeds und reale OpenWrt-/Qualcomm-NSS-Hardwaretests
bleiben ebenfalls offen. Go96 ist keine vollständige 1:1-Abnahme.

---

## Go95-Ergänzung

`trafficchart-rdns` wird jetzt differenzgetestet (Original-Skript unter
/bin/sh mit BusyBox-awk/sort). Behobene Abweichungen: Todo-Auswahl mit
Ganzzeilen-Regex und rohen Schlüsseln; Merge mit „letzte Zeile gewinnt",
byteweiser Zeilenerhaltung, awk-Zahlenkoerzierung und deterministischer
Gleichstandsordnung; ASCII-only `tolower` und `$1`-Feldlogik in der PTR-Prüfung;
Schleifentakt (sofort, dann 5 s nach jedem Zyklus); Symlink-Prüfung vor chmod;
nicht fatale Schreibfehler.
Bewusste Abweichung: nicht endliche Ablaufwerte (`inf`/`nan`) werden wie in
`awkNumeric` als 0 gelesen. Die echten `dig`-/`drill`-/`nslookup`-Binärvarianten sind auf OpenWrt noch
nicht einzeln gegen den neuen direkten DNS-Wire-Pfad differenzgetestet. Der
Go-Pfad verwendet jetzt für IPv4/IPv6 den DNS-Transport direkt; IPv4-mapped-
IPv6 wird dabei ausdrücklich als `ip6.arpa` abgefragt.
Verifiziert: gofmt, build, vet, vollständige Testsuite. Race-Lauf, verify-layout
und Cross-Builds wurden für Go95 nicht ausgeführt.

## Go94-Ergänzung

Differentialtests gegen das mitgelieferte `trafficchart-hosts` (unter `/bin/sh`
mit BusyBox-`awk`, Stub-`ip`/`uci`) in Verbindung mit den Annahmeregeln des
Original-Aggregators (`nonhost()`, `mac_ok()`, Namens-Sanitizing). Dabei
gefundene und behobene Abweichungen:

- **Rangfolge statischer Konfiguration:** Statische `config host`- und
  `config domain`-Zuordnungen werden im Original zuletzt ausgegeben und
  überschreiben Neighbour- und Lease-Zeilen. Go ließ die „live“ bekannte
  Zuordnung gewinnen. Ein Domain-Alias wird nur noch durch eine statische
  Host-Adresse (eindeutig oder mehrdeutig) blockiert, nicht durch Live-Zeilen.
- **Statische MAC-Zählung:** Der Besitz einer statischen Adresse zählt wie im
  Original jede syntaktisch gültige MAC (auch Multicast); `mac_ok()` greift erst
  im Aggregator. Bindestrich-MACs (`aa-bb-…`) werden nicht mehr umgeschrieben.
- **`ip`-Werte:** Nur Leerzeichen und Tabs trennen Adressen, ein Komma bleibt
  Teil des Tokens.
- **Lease-Datei:** Zeilen werden wie `split(line, f, /[ \t]+/)` zerlegt, eine
  führende Leerstelle verwirft die Zeile. Die Namenszeile (`N`) entsteht
  unabhängig davon, ob die Lease-IP parsbar ist; Ablauf wird numerisch
  verglichen.
- **Neighbour-Zeilen:** Das letzte `lladdr` gewinnt und `<ip> lladdr <mac>`
  (drei Felder) ist gültig; MACs werden strikt (nur Doppelpunkt) geprüft.
- **odhcpd-ubus:** Interfaces werden in JSON-Dokumentreihenfolge durchlaufen
  (`json_get_keys`), nicht sortiert; bei gleicher Adresse gewinnt das zuletzt
  genannte Interface.
- `DHCP_NOW` wird wie im Skript ausgewertet; ein gesetztes, aber leeres
  `DHCP_LEASE_FILE` bedeutet „keine Lease-Datei“.
- Tests: `hosts_reference_test.go` (Lease-/Neighbour-/Adress-Szenarien,
  25 statische UCI-Szenarien jeweils als Einzelzeile und als wiederholte
  Listenzeilen, Rangfolge, MAC-Besitz) und
  `TestODHCPDInterfacesAreWalkedInDocumentOrder`. Die ersten Läufe schlugen vor
  den Korrekturen an genau den oben genannten Stellen fehl.
- Bekannte Restabweichung: IPv4-mapped IPv6-Text (`::ffff:a.b.c.d`) wird in
  Go zu IPv4 entpackt, das Original expandiert ihn als IPv6; die üblichen
  OpenWrt-Quellen `ip neigh`, `ip addr` und dnsmasq liefern solche Zeilen nicht.
- (Go101 behoben) Die odhcpd-Parser verwenden jetzt rohe JSON-Objekte und
  reproduzieren `json_select ... || continue` sowie `while json_is_a idx object`
  für Interfaces, Lease-Arrays und IPv6-Adressarrays. Vor dem ersten
  Nicht-Objekt verarbeitete Werte bleiben erhalten; spätere Elemente derselben
  Liste werden nicht besucht. Die direkte libubox-`jshn.sh`-Ausführung gegen
  das Original bleibt mangels jshn-Laufzeit hier nicht verfügbar.
- Verifiziert (BusyBox v1.36.1, Go 1.22.2): `go vet`, `go test -count=1 ./...`,
  fokussierter Race-Lauf der Hosts-/odhcpd-Tests, `make verify-layout`,
  Cross-Builds arm64/armv7/mipsle-softfloat. Ein vollständiger Race-Lauf wurde
  nicht ausgeführt.
- Weiter offen: externe Aggregator-Referenz-Seeds, reale OpenWrt-/NSS-Hardware.
  Keine vollständige 1:1-Abnahme.

## Go93: Dynamische WAN-/L3-Geräte aus dem laufenden netifd-Status

Der direkte Abgleich von `trafficchart-v6prefixes` hat eine echte Abweichung
im WAN-Ausschluss aufgedeckt: Das Shell-Original fragt für jedes konfigurierte
`wan_dev` sowie für `wan` und `wan6` den laufenden Status über
`ubus call network.interface.<name> status` ab und berücksichtigt daraus
sowohl `device` als auch `l3_device`. Go leitete diese Geräte bisher nur aus
der statischen `/etc/config/network`-Konfiguration und der PPPoE-Namensregel
ab. Dynamisch von netifd angelegte oder geänderte L3-Geräte konnten dadurch
fehlen; ein WAN-GUA-Präfix konnte fälschlich als LAN-Präfix klassifiziert
werden.

`discoverWANInterfaces()` ruft jetzt den bereits portierten nativen ubus-
Client für alle entsprechenden logischen Interfaces auf. Beide Runtime-Felder
werden nach derselben Interface-Namensvalidierung wie die Shell-Referenz in
die WAN-Menge aufgenommen. Die Statusabfrage ist best-effort und teilt sich
ein begrenztes Fünf-Sekunden-Zeitbudget; Fehler oder ungültige JSON-/Interface-
Namen bleiben nicht fatal, wie bei den optionalen ubus-Aufrufen des Originals.
Die statische UCI-Auflösung und die Default-Route-Erkennung bleiben als
zusätzliche Quellen bestehen.

Der neue Integrationstest stellt vier echte ubus-Protokoll-Dialoge über einen
lokalen Unix-Socket nach (`wan_custom`, `wan_backup`, `wan`, `wan6`). Er prüft
nicht nur die eingelesenen Namen, sondern die daraus erzeugte IPv6-LAN-Prefix-
RegEx: dynamische WAN-`device`-/`l3_device`-Präfixe werden ausgeschlossen,
während das `br-lan`-Präfix erhalten bleibt. Ein weiterer Test verwirft
ungültige Runtime-Interface-Namen.

Verifiziert: gezielte ubus-/WAN-Integrationstests sowie vollständige Go-Tests,
`go vet`, fokussierte Race-Tests der geänderten WAN-/ubus-Fälle, OpenWrt-Layout, Shell-Syntax und statische Linux-
Cross-Builds für amd64, arm64, armv7 und mipsle/softfloat. Der vollständige
Race-Lauf überschritt das lokale Zeitlimit und wird nicht als bestanden
ausgewiesen.

Dies schließt die dynamische WAN-Geräteermittlung dieses Helfers. Es belegt
keine vollständige Host-/Lease-/NDP-Parität des Gesamtsystems; die externe
Aggregator-Referenz-Seed-Suite und Tests auf echter OpenWrt-/Qualcomm-NSS-
Hardware bleiben offen.

---

## Go92-Ergänzung

- `decodeDNSResource()` akzeptiert CNAME-RDATA nur, wenn der kodierte Name am
  ursprünglichen RDATA-Offset exakt bis zum Ende des RDLENGTH reicht.
  Kompressionspointer in andere DNS-Nachrichtenbereiche sind weiterhin zulässig;
  aus dem nächsten Resource Record geliehene Bytes werden verworfen.
- HTTPS-/SVCB-SvcParams werden vollständig validiert, bevor Antworten erzeugt
  werden: TLV-Grenzen, strikt steigende/eindeutige ParamKeys, vollständige
  IPv4-/IPv6-Hint-Adressen und leere Parameterliste im AliasMode. Fehlende oder
  fehlerhafte spätere Parameter lassen keine Teil-Hints zurück.
- `dnsTCPAssembler` vergleicht nun einen neu zusammenhängenden Datenbereich mit
  zuvor gepufferten Out-of-Order-Segmenten. Identische Überlappungen bleiben
  zulässig; widersprüchliche Bytes lassen `queueDNSTCPPayload()` fehlschlagen
  und führen zum Verwerfen der betreffenden TCP-DNS-Streaminstanz.
- Gezielte Regressionen decken CNAME-RDLENGTH, gültige CNAME-Kompression,
  fehlerhafte SvcParam-Sequenzen und TCP-Overlap-Übergänge ab.
- Verifiziert: `go test -count=1 ./...`, `go vet ./...`, `make verify-layout`,
  OpenWrt-Shell-Syntax, fokussierte `go test -race`-Läufe der geänderten
  DNS-Wire-/TCP-Pfade und statische CGO-freie Linux-Cross-Builds für amd64,
  arm64, armv7 und mipsle/softfloat. Der vollständige Race-Test überschritt
  das lokale Ausführungszeitlimit und gilt daher nicht als bestätigt.
- Weiter offen: vollständige externe Aggregator-Referenz-Seeds und reale
  OpenWrt-/Qualcomm-NSS-Hardwaretests. Keine vollständige 1:1-Abnahme behauptet.

## Go91-Ergänzung

- **SNI `valid_name()`-Parität:** Der ClientHello-SNI-Parser verwendet nicht
  länger den generischen Host-Normalisierer, der führende/abschließende Punkte
  entfernt. Er verwirft ungültige SNI-Namen wie `.example.com`, `example.com.`,
  leere Labels, Labels über 63 Byte, Domains über 253 Byte und verbotene
  Zeichen, entsprechend `trafficchart-sni`'s `valid_name()`.
- **SNI-Stream-Eviction:** Die 128 Einträge in `stream_time` werden bei gleichem
  Alter mit dem ersten Kandidaten des BusyBox-AWK-Hash-Walks verdrängt. Ein
  separater `streamOrder`-Index bildet Einfügen, Löschen, Timeout und Abschluss
  der Streams ab.
- **Netify-`apps.map`:** Die Ausgabe verwendet jetzt dieselbe BusyBox-AWK-
  Hash-Walk-Reihenfolge wie das Original `for (k in map)`. Expiry-Delete und
  späteres Reinsert aktualisieren den Hash-Order-Index analog zu AWK.
- **Regressionstests:** `TestParseTLSClientHelloSNIUsesStrictOriginalHostnameValidation`,
  `TestSNIStreamEvictionTieBreakMatchesBusyBoxAWK` und
  `TestAppStreamMapWalkMatchesBusyBoxAWK`.
- **Verifikation:** Go 1.23.2 / BusyBox awk 1.37.0; vollständige Go-Testsuite,
  `go vet`, vollständiger Race-Test `go test -race -count=1 ./internal/traffic`,
  OpenWrt-Layout, Shell-Syntax sowie statische Linux-Cross-Builds amd64,
  arm64, armv7 und mipsle/softfloat bestanden.
- **Weiter offen:** vollständige externe Aggregator-Referenz-Seeds und reale
  OpenWrt-/Qualcomm-NSS-Hardwaretests. Keine vollständige funktionale
  1:1-Abnahme des Gesamtsystems behauptet.

---

## Go90-Ergänzung

- **SNI-Payload-Limit:** `trafficchart-sni` hält `stream_hex` als Hex-Text und
  verwirft bei `length(stream_hex) > 65536`. Die native Go-Implementierung
  nutzte zuvor 64 KiB Binärpayload und akzeptierte damit doppelt so viel. Das
  Limit beträgt nun exakt 32 KiB; ein Grenztest prüft 32.768 und 32.769 Byte.
- **SNI-Cache / `mexp`:** Das Original hält höchstens 4.096 Maps. Wenn eine
  neue Map eingefügt wird, läuft es über `mexp`, findet den kleinsten Ablauf
  mit strikt `<` und behält bei Gleichstand den ersten Schlüssel des BusyBox-
  Walks als Opfer. Go verwendet jetzt denselben Walk. Der `sni.map`-Flush
  traversiert ebenfalls `mexp`-Reihenfolge, statt Tuple-Schlüssel zu sortieren.
- **DNS-Map-Cache / `map_exp`:** Das Original begrenzt auf 8.192 Einträge.
  Es ermittelt das minimale Ablaufdatum in einem AWK-Walk und löscht im
  folgenden Walk den ersten passenden Eintrag. Go bildet beide Phasen über
  dieselbe BusyBox-Reihenfolge ab. Live- und Old-Map-Dateien filtern jeweils
  denselben `map_exp`-Walk, entsprechend `flush()` und `flush_old()`.
- **DNS-Pending-Cache / `req_time`:** Bei 4.096 ausstehenden Anfragen wird
  die erste Anfrage mit minimalem Erstellzeitpunkt im BusyBox-Walk verdrängt.
  Retransmits aktualisieren den vorhandenen Schlüssel und belegen keinen
  weiteren Slot. Go führt dafür einen separaten `pendingOrder`-Walk, der beim
  Antwort-Match und bei Ablauf genauso entfernt wird wie das Originalarray.
- **Differentialtests:** `TestSNIStreamPayloadLimitMatchesOriginalHexBuffer`,
  `TestSNICacheEvictionAndFlushOrderMatchBusyBoxAWK`,
  `TestDNSCacheEvictionAndFlushOrderMatchBusyBoxAWK` und
  `TestDNSPendingCacheEvictionMatchesBusyBoxAWKAndRefreshDoesNotEvict`.
  Die Cachetests erzeugen 4.096/8.192 Einträge und vergleichen Eviction-Opfer
  und komplette Map-Reihenfolge direkt mit dem Original unter BusyBox awk.
- **Verifikation:** Go 1.23.2 / BusyBox awk 1.37.0; `go test -count=1 ./...`,
  `go vet ./...`, fokussierte Race-Tests für DNS-/SNI-Eviction,
  `make verify-layout`, Shell-Syntax und vier statische Linux-Cross-Builds
  (amd64, arm64, armv7, mipsle/softfloat) bestanden.
- **Weiter offen:** vollständige externe Aggregator-Referenz-Seeds und reale
  OpenWrt-/Qualcomm-NSS-Hardwaretests. Die geänderten Cachepfade sind gegen
  BusyBox-AWK differenziert; das ist keine vollständige 1:1-Abnahme des
  Gesamtsystems.

---

## Go89-Ergänzung

- **IPv4-Reassemblierung:** Der native Captureloop puffert IP-Fragmente anhand
  von Quell-/Zieladresse, Identification, Protokoll und Capture-Interface.
  Offset und MF werden korrekt in Bytebereiche übersetzt; bei vollständiger
  lückenloser Abdeckung wird der Transport-Payload dekodiert.
- **IPv6-Reassemblierung:** Der Parser läuft bis zum Fragment-Header durch die
  unfragmentable Extension Headers. Der Fragment-Header wird entfernt; nach
  dem Zusammensetzen wird der im Fragment-Header bezeichnete Next-Header
  einschließlich möglicher Destination-Options-/AH-Ketten dekodiert.
  Atomic Fragments bleiben im direkten Parserpfad.
- **Reihenfolge und Sicherheit:** Out-of-Order-Fragmente werden unterstützt.
  Exakte Duplikate werden ignoriert; überlappende oder widersprüchliche
  Fragmentbereiche verwerfen das ganze Datagramm. Unvollständige Zustände
  verfallen nach 30 Sekunden. Grenzen: 128 offene Datagramme, 128 Fragmente je
  Datagramm und 4 MiB global gepufferte Nutzdaten. Reservierte Bits,
  nicht-8-Byte-ausgerichtete Nicht-Endfragmente sowie widersprüchliche
  Endlängen werden verworfen.
- **Capture-BPF:** IPv4-Pakete mit gesetztem MF- oder Offset-Feld passieren den
  Filter ohne Transport-Portprüfung, damit auch Nicht-Erstfragmente ohne
  sichtbaren TCP-/UDP-Port in Go ankommen. Go validiert den Transportheader
  erst nach vollständiger Reassemblierung.
- **End-to-End-Regressionen:** IPv4-Fragmentierung wird bis zum DNS-over-UDP-
  `dns.map`-Eintrag und bis DNS-over-TCP samt Längenpräfix getestet. Separate
  Parser-/Reassembler-Tests decken IPv4-TCP, IPv6-UDP, fragmentable IPv6-
  Extension-Headers, Out-of-Order, Interface-Isolation, Overlaps, Ablauf und
  fehlerhafte Fragmentfelder ab.
- **Verbleibende Grenzen:** Die Implementierung ist bewusst speicher- und
  zeitbegrenzt; sie ist keine vollständige IPv4/IPv6-Stack-Reassemblierung
  (Jumbograms, beliebige IP-Protokolle und ungewöhnliche Pathologie-/Treiber-
  Kombinationen werden nicht beansprucht). Externe vollständige Aggregator-
  Referenz-Seeds und echte OpenWrt-/Qualcomm-NSS-Hardwaretests fehlen weiter.

---

## Go88-Ergänzung

- **IPv6-Fragment-Header im nativen Capture:** `parseNetworkPacket()` hat
  bisher jedes Paket mit Next-Header 44 verworfen. Das schloss auch IPv6
  Atomic Fragments aus (Fragment Offset 0, M-Bit 0), obwohl deren Nutzlast
  vollständig in diesem Paket steht und keine Reassemblierung benötigt.
  Go entfernt jetzt den gültigen 8-Byte-Fragment-Header, setzt das nächste
  Protokoll fort und dekodiert TCP/UDP wie bei einem unfragmentierten Paket.
- **Historisch:** In Go88 wurden nicht-atomare IPv4-/IPv6-Fragmente noch
  verworfen. Go89 ergänzt dafür den begrenzten Reassembler; die genauen Limits
  und verbleibenden Protokollgrenzen stehen im aktuellen Go89-Abschnitt.
- **Regressionen:** `TestParseNetworkPacketIPv6AtomicFragmentNeedsNoReassembly`
  prüft Atomic, More-Fragments, Nicht-Initialfragment und reservierte Bits.
  `TestNativeCaptureBPFRestrictsDirectTransportPorts` stellt sicher, dass der
  AF_PACKET-BPF-Kandidat Atomic Fragments passieren lässt.
  `TestNativeDNSIPv6AtomicFragmentProducesClientScopedMap` verarbeitet eine
  Anfrage und Antwort durch den nativen DNS-Pfad und prüft den Eintrag in
  `dns.map`.
- **Verifikation:** Go 1.23.2; `go test -count=1 ./...`, `go vet ./...` und
  `go test -race -count=1 ./internal/traffic` bestanden. Layout-, Shell- und
  Cross-Build-Ergebnisse werden im aktuellen Build-Abschnitt ergänzt.
- **Weiter offen (nach Go89):** vollständige externe Aggregator-Referenz-Seeds
  sowie End-to-End-Tests auf echter
  OpenWrt-/Qualcomm-NSS-Hardware. Dies belegt keine vollständige funktionale
  1:1-Parität des Gesamtsystems.

---

## Go87-Ergänzung

- **`dns.old`-Commit-Marker:** Ohne `dns.old.ver` setzt das Original den
  Versionszustand auf `-`, leert den verwendbaren Old-DNS-Snapshot und kehrt
  ohne Dateizugriff zurück. Go lädt die Datei jetzt ebenfalls nur mit
  vorhandenem Marker. Ein fehlender Marker und ein vorhandener leerer Marker
  bleiben verschieden: Ersterer hält den Snapshot leer; Letzterer löst den
  Legacy-Reload pro Poll aus. Tests prüfen Markerentzug, Markerwiederkehr und
  Datenzeilen ohne Commit.
- **Clear-before-read bei neuer Generation:** `apps.map`, `dns.map`, `dns.old`,
  `sni.map` und `rdns.map` veröffentlichen jetzt zuerst das neue Versions-
  token und leeren den vorigen Snapshot, bevor die neue Datei gelesen wird.
  Ein Open-Fehler lässt keine Altgeneration weiterwirken.
- **Partielle Lesevorgänge:** AWK verarbeitet die vollständigen Zeilen, die
  `getline` vor einem späteren Fehler geliefert hat. Die Go-Scannerpfade
  veröffentlichen deshalb den gültigen gelesenen Präfix auch bei einem späteren
  Scannerfehler; `rdns.map` hatte diesen Präfix bisher verworfen. Ein
  RDNS-Regressionsfall erzwingt den Scannerfehler nach einer gültigen Zeile.
- **FASTPATH-Interaktion:** Der `dns.old`-Sentinel `-` beschreibt gerade keinen
  veröffentlichten Resolver-Snapshot und ist daher kein Generationstoken.
  Zusätzlich darf FASTPATH Poll-Reloads ohne Commit-Marker nicht übergehen:
  `apps.map` wird durch `appMapGeneration` geschützt; bei konfigurierten
  markerlosen/leer markierten `dns.map`, `sni.map` und `rdns.map` werden normale
  Flows erneut aufgelöst. Proxy-Service-Flows werden hiervon nicht unnötig
  blockiert, da sie keine App-/Host-Auflösung durchlaufen. Tests ergänzen den
  normalen 4/4-Fast-vs.-Slow-Vergleich um geänderte Legacy-Map-Inhalte bei
  identischem Conntrack-Snapshot.
- **Tests:** `TestDNSOldMapRequiresPublishedVersionMarker`,
  `TestDNSMapsClearPreviousGenerationBeforeUnreadableReplacement`,
  `TestAppsMapUnreadablePublishedGenerationClearsPreviousSnapshot`,
  `TestSNIMapUnreadablePublishedGenerationClearsPreviousSnapshot`,
  `TestRDNSMapScannerErrorKeepsCompleteRowsFromPublishedGeneration`,
  `TestAggregatorFastPathRechecksMarkerlessAppsMapWhenContentChanges`,
  `TestAggregatorFastPathRechecksMarkerlessDNSMapWhenContentChanges`,
  `TestAggregatorFastPathRechecksMarkerlessSNIMapWhenContentChanges`,
  `TestAggregatorFastPathRechecksEmptyMarkerRDNSMapWhenContentChanges` und
  `TestAggregatorFastPathMatchesDisabledPathForIdleRows`.
- **Verifikation:** Go 1.23.2 / BusyBox awk 1.37.0; `go test -count=1 ./...`,
  `go vet ./...`, `go test -race ./internal/traffic`, `make verify-layout`,
  `sh -n ../openwrt/trafficchart` sowie statische Cross-Builds Linux amd64,
  arm64, armv7 und mipsle/softfloat bestanden.
- **Weiter offen:** vollständige externe Aggregator-Referenz-Seeds und
  End-to-End-Abnahme auf echter OpenWrt-/Qualcomm-NSS-Hardware. Die Prüfung
  deckt die beschriebenen Map- und FASTPATH-Pfade ab, nicht sämtliche
  Kernel-/Treiberkombinationen oder die vollständige funktionale
  1:1-Parität des Gesamtsystems.

---

## Go86-Ergänzung

- **`acct()` / `app_name()` / `APP_MAX`:** Das Original führt jede
  aufgelöste App während `parse_pass()` durch `acct()`, auch wenn der aktuelle
  Byte-/Paket-Delta null ist. `app_name()` belegt daher bereits beim Warmstart
  `aseen`-/APP_MAX-Slots. Go übersprang solche Buchungen zuvor. Der Guard wurde
  entfernt; Tests prüfen, dass der erste App-Name den Slot erhält und der
  nächste auf `(other)` fällt. `top_flows` bleibt davon getrennt und zeigt
  `app_disp()` ohne APP_MAX-Kappung (`TestAppMaxAppliesToAccountingButNotTopFlows`).
- **Router-Pool-App-IDs:** Router-Proxy-Pools verwenden nun `app_name()`-
  Accounting-Schlüssel statt des ungekürzten Anzeige-Labels. Auch Null-Delta-
  `acct()` erzeugt `rti`-Schlüssel; deren BusyBox-Hash-Walk-Reihenfolge kann
  spätere Gleichstandsentscheidungen ändern. `TestAppMaxUsesAccountingKeyForRouterProxyPoolsButNotTopFlows` deckt Warmstart,
  Proxy-Pool und `top_flows` getrennt ab.
- **Netify-Pending und Poll-Phasen:** Eine Auflösung innerhalb von
  `parse_pass()` bucht die angesammelten Bytes/Pakete einschließlich des
  aktuellen Deltas einmalig in den Router-Proxy-Pool. Der normale Router-Pfad
  überspringt dann das erneute Buchen desselben Poll-Samples. Ein Release im
  späteren GONE-Sweep bleibt dagegen außerhalb des bereits gelaufenen
  `router_attribute()`-Passes. Tests: `TestPendingRouterFlowResolutionDoesNotDoubleCountCurrentPollSample`,
  `TestPendingRouterFlowResolvedDuringParseEntersCurrentProxyPool` und
  `TestGoneSweepPendingRouterFlowIsNotAddedToProxyPool`.
- **Geräte-/Wi-Fi-Identität:** `dev_key()`-IPv4-Anzeige folgt der aktuellen
  Flow-Adresse statt einer beliebigen Host-Inventaradresse derselben MAC.
  `(other)`-Name/IPv4-Fallback wurden gegen die Original-AWK-Funktion geprüft.
  `wifi_pass()` setzt keinen erfundenen IPv4-Wert; ein bestehender Fallback
  bleibt erhalten. Der nl80211-Dump bewahrt die Helper-Reihenfolge für die
  AWK-kompatible Snapshot-Verarbeitung. Tests umfassen
  `TestCappedOtherDeviceDisplayMatchesOriginalDevKey`,
  `TestWiFiPassOnlySetsHostnameAndPreservesExistingIPv4Display` und
  `TestAggregateNL80211WiFiRowsMatchBusyBoxAWKHashWalk`.
- **Proxy-Differentialumfang:** Der AWK-Vergleich prüft jetzt zusätzlich
  Paket-Pools (`qrp`), `qvwifi`-Flags und Szenarien mit 520 App-/Geräte-Keys
  über mehrere Hash-Rebuilds hinweg (`TestAttrPoolHashRebuildAndLargeTieSetsMatchBusyBoxAWK`).
  Bestehende Tests decken außerdem `PollIncomplete`, Tuple-Reuse, partielle
  Credits und fractional residuals ab.
- **Verifikation:** Go 1.23.2; BusyBox awk 1.37.0. `go test -count=1 ./...`,
  `go vet ./...`, `go test -race -count=1 ./internal/traffic`,
  `make verify-layout`, `sh -n ../openwrt/trafficchart` und Cross-Builds
  für Linux amd64, arm64, armv7 sowie mipsle/softfloat bestanden.
- **Weiter offen:** vollständige externe Aggregator-Referenz-Seeds,
  End-to-End-Tests auf echter OpenWrt-/Qualcomm-NSS-Hardware sowie alle
  Kernel-/Treiber-/Gerätekombinationen. Vollständige funktionale 1:1-Parität
  des Gesamtsystems ist noch nicht nachgewiesen.

---

## Go85-Ergänzung

- **Proxy-Attribution (`router_attribute()` / `attr_match()` / `attr_expire()`):**
  Die in Go84 als offen markierte Gleichstandsauflösung folgt jetzt den
  BusyBox-Hash-Walks des Originals. `attrOrderState` (`proxy_attr_order.go`)
  bildet die Arrays `rti`/`rto` und `vdl`/`vul` (pro Poll, am Anfang von
  `parse_pass()` geleert), die persistenten Pools `qr`/`qv` mit dem echten
  Schlüssel `dir SUBSEP n SUBSEP name` sowie die lokalen `ra`/`vd`/`sel` je
  `attr_match()`-Aufruf nach. Die App-/Geräteauswahl (erster strikt größter
  unbenutzter Eintrag) und die gierige Paarung (`sel` × `vd`, striktes `<`)
  laufen in dieser Walk-Reihenfolge statt lexikografisch.
- **AWK-exakte Float-Pools:** Exakte Gleichstände hängen am letzten Bit.
  `qrVal`/`qvVal` führen die Poolwerte mit denselben Operationen wie AWK
  (Summation in Walk-Reihenfolge, `f = 1 - cr/ra`, `qr[k] *= f`, Löschung bei
  `f <= 0` oder Wert `< 0,5` je *Schlüssel*, erst nach der Paarungsschleife).
  Die Go-`proxySample`s bleiben Metadatenträger für Host-/History-Umbuchungen
  und werden nach jeder Direction auf den Poolwert abgeglichen. Zuvor wurde
  die 0,5-Byte-Grenze je Einzelsample statt je zusammengeführtem Poll-Schlüssel
  geprüft; das ist mitkorrigiert.
- **`n`-Spiegel:** `awkPoll`/`awkPollOffset` spiegeln das nie zurückgesetzte
  AWK-`n` (`hist_reset()` setzt `n` nicht zurück; Go setzt `pollSequence` und
  `proxyPoll` zurück). Da `n` als Text im Hash-Schlüssel steckt, ist der
  absolute Wert für die Walk-Reihenfolge relevant. `pollSequence` selbst wurde
  nicht verändert.
- **`busyboxAWKArray.Clear()`:** `split("", a)`, `delete a` und Löschen aller
  Schlüssel behalten die gewachsene Bucket-Tabelle (gegen BusyBox 1.36.1
  gemessen); frische lokale Arrays beginnen wieder bei 61 Buckets.
- **Tests:** `TestAttrMatchTiesAndPoolOrderMatchBusyBoxAWK` extrahiert die drei
  AWK-Funktionen aus `trafficchart-agg`, führt sie unter `busybox awk` aus und
  vergleicht 400 Zufallsszenarien (je 9 Polls, absichtlich gleiche Volumina,
  UTF-8-Namen, `n` über 999→1000, explizite `attr_ports`, wechselnde
  `ATTR_MIN`/`SHARE`/`MAX_*`/`POLLS`) Zeile für Zeile: jede Paarung, die
  Walk-Reihenfolge von `qr`/`qv` nach jedem Poll und alle Poolwerte bitgenau
  (`%.17g`). Mutationscheck: Mit lexikografischer App-Auswahl schlägt der Test
  bei Seed 3 an (`(other)` statt `Netflix`). Zusätzlich prüft
  `TestBusyBoxAWKArrayMultipleRebuildsAndClearKeepGrownTable` drei
  Rebuild-Stufen (61→251→1021→4093) und das Clear-Verhalten.
- **In Go86 nachgeprüft/behoben:** verzögerte Netify-Auflösung während des
  Parse-Passes wird jetzt mit dem kumulierten Delta genau einmal gebucht;
  Null-Delta-`acct()` erzeugt `rti`-/`aseen`-Schlüssel zur richtigen Zeit.
  `qrp` und `qvwifi` sind Teil des Differentialtests; 520-Key-Pools,
  `PollIncomplete` und Tuple-Reuse besitzen zusätzliche Tests. Die in Go83
  notierten `(other)`-Anzeige-, Wi-Fi-Reihenfolge- und `aseen`-Zeitpunkt-Themen
  sind mit Go86-spezifischen Regressionstests nachgeprüft. Sie gelten nicht
  mehr als bekannte offene Abweichungen dieses Portstands.
- Verifiziert (BusyBox v1.36.1, Go 1.27.4 mit `go 1.22` in go.mod): `go vet`,
  `go test -count=1 ./...`, vollständiger Race-Lauf von `internal/traffic`,
  `make verify-layout`, gofmt, Cross-Builds amd64/arm64/armv7/mipsle-softfloat.
- Weiter offen: vollständige externe Aggregator-Referenz-Seeds sowie reale
  OpenWrt-/Qualcomm-NSS-Hardwaretests. Eine vollständige 1:1-Abnahme ist damit
  nicht belegt.

## Go84-Ergänzung

- `skip_top` (`skip_json()`): Die fünf Durchläufe über `for (k in skip_ip)`
  wählen im Original den ersten strikt größten unbenutzten Eintrag. Bei gleichen
  Byte-Summen entscheidet daher die BusyBox-Hash-Walk-Reihenfolge des rohen
  Quellschlüssels. Go sortierte bisher lexikografisch nach der gekürzten
  Anzeigeadresse. `skipIPOrder` bildet das insert-only `skip_ip`-Array ab
  (Einfügen beim ersten `skip_ip[src] += d`, Leeren beim History-Reset);
  `skipTopRows()` sortiert stabil nach Bytes. Die v6short-Kürzung wird nur noch
  für die Ausgabe angewendet.
- Neuer Differentialtest führt das mitgelieferte `skip_json()` mit Gleichständen
  unter `busybox awk` aus. Mutationscheck: Mit lexikografischem Tie-Break
  lieferte Go `192.0.2.250…`, BusyBox `203.0.113.9…`.
- (In Go85 behoben) Gleichstandsauflösung in der
  Proxy-Attribution (`router_attribute()`: App-Pick über `ra`, Geräte-Pick über
  `vd`, gieriges Paar-Matching über `sel` × `vd`) folgt in Go weiterhin
  lexikografisch. Das Original wertet dort Hash-Walks über poll-übergreifende
  Arrays (`qr`/`qv`) und pro Poll neu aufgebaute Arrays (`rti`/`rto`/`vdl`/`vul`)
  aus; Go hält die Einfügereihenfolge dieser Arrays nicht. Betroffen sind nur
  exakt gleiche Float-Bytesummen oberhalb von `ATTR_MIN`.
- Verifiziert (BusyBox v1.36.1, Go 1.22.2): `go vet`, `go test -count=1 ./...`,
  vollständiger Race-Lauf von `internal/traffic`, `make verify-layout`,
  Cross-Builds arm64/armv7/mipsle-softfloat.
- Weiter offen: vollständige externe Aggregator-Referenz-Seeds sowie reale
  OpenWrt-/Qualcomm-NSS-Hardwaretests.

## Go83-Ergänzung

- **256-Geräte-Kappe (`dev_key()` und Wi-Fi-Schleife):** Sobald 256 verschiedene
  Geräteschlüssel existieren, wird jedes weitere neue Gerät auf das gemeinsame
  Gerät `(other)` gebucht (`!(key in dseen) && ndev >= 256`). Go hatte diese
  Grenze bisher nicht; `a.devices` wuchs unbegrenzt. `router` ist wie bei
  `router_key()` nie betroffen. Im Wi-Fi-Pfad zählen Stationen jenseits der
  Kappe auf `(other)` und markieren sowohl die MAC als auch `(other)` als aktiv.
- **`dseen`/`aseen` in BusyBox-Hash-Reihenfolge:** Analog zu `hseen` (Go79–81)
  führt Go jetzt `deviceAWKOrder` und `appAWKOrder`. Einfügungen entstehen an
  den Stellen von `dev_key()`/`router_key()`/Wi-Fi-Schleife/`app_add()`,
  `dev_merge()` fügt `new` ein und löscht `old`, ein History-Reset leert beide.
- **Gleichstandsauflösung** folgt dort nun dem AWK-`for-in`-Walk statt der
  lexikografischen Sortierung: Live-`row_keep()` für Geräte (Rate- und
  Volumen-Top-K), die 30 App-Tooltip-Owner sowie `hist_topk(12, 0)` für Apps
  und `hist_topk(8, 1)` für Geräte (5-min-, Stunden- und Tages-Buckets).
  Ein Mutationstest belegt den Unterschied: Mit der alten lexikografischen
  Auflösung behielt Go `…:01/…:02`, BusyBox awk `…:0a/…:0b`.
- `reconcile_v6_devices()` iteriert in `dseen`-Reihenfolge statt sortiert und
  ruft `router_key()` einmalig vor dem ersten Merge auf, sodass die durch
  Merges ausgelösten `dseen`-Einfügungen dieselbe Kettenreihenfolge ergeben.
- Der Wi-Fi-Pfad iterierte im damaligen Go83-Stand über eine Go-Map. In Go86
  wird die Reihenfolge des nl80211-Helper-Dumps über `lastWiFiOrder` bewahrt;
  `wifiSampleWalk()` führt die Aggregation anschließend in der vom Original
  erwarteten Reihenfolge aus (BusyBox-Differentialtest).
- Neue Tests (`device_app_order_test.go`): Differential gegen `busybox awk`
  für Kappe, `(other)`-Buchung und Walk-Reihenfolge über 300 Geräte; Ausführung
  des mitgelieferten `row_keep()`/`kt_ins()` mit Gleichständen für ROW_KEEP
  2/3/5; History-Geräte-/App-Ties; `dev_merge`-/Reset-Pflege; Wi-Fi-Kappe.
- Historische Restabweichungen (in Go86 erneut geprüft und korrigiert; nicht
  mehr als aktueller Stand zu lesen):
  - `(other)`-Gerätelabel: Go86 aktualisiert `dname`/`dvip` nun wie das
    Original mit dem zuletzt hineingefalteten Host bzw. der zuletzt gesehenen
    IPv4-Adresse (`TestCappedOtherDeviceDisplayMatchesOriginalDevKey`).
  - Wi-Fi-Station-Dump-Reihenfolge: Go86 erhält die Originalreihenfolge aus
    dem Helper-Dump, statt sie durch eine Go-Map zu verlieren.
  - `aseen`: Go86 führt aufgelöste Apps wie `acct()` bereits bei Null-Delta
    durch `app_name()`; damit stimmen APP_MAX-Slot und Einfügezeitpunkt.
- Verifiziert (BusyBox v1.36.1, Go 1.22.2): `go vet`, `go test -count=1 ./...`,
  vollständiger Race-Lauf von `internal/traffic`, `make verify-layout`,
  Cross-Builds arm64/armv7/mipsle-softfloat.
- Weiter offen: vollständige externe Aggregator-Referenz-Seeds sowie reale
  OpenWrt-/Qualcomm-NSS-Hardwaretests.

## Go82-Ergänzung

- `awkNumeric()` bildet die `strtod()`-basierte Zahlenkoerzierung von BusyBox
  awk jetzt auch für Hexadezimalzahlen ab: `0x10` = 16, `0X1F` = 31,
  `-0x10` = -16, Hex-Gleitkommaliterale (`0x1.8p1` = 3, `0x.8` = 0,5) sowie
  ein unvollständiger Exponent (`0x1p` = 1). Ein nacktes `0x`/`0xg` ergibt wie
  bei `strtod` 0; `010` bleibt dezimal 10. Betroffen sind alle numerischen
  Umgebungs-Overrides (`INTERVAL_MAX`, `TOOLTIP_EVERY`, `MX_MAX`, `PAIR_MAX`,
  `UN_WIN*`, `L2_*`, `CAL_*`, `HM_*`, `ATTR_*` usw.).
- Bewusste, dokumentierte Abweichung: nicht endliche `strtod`-Ergebnisse
  (`inf`, `Infinity`, `nan`, `1e999`) werden weiterhin auf 0 abgebildet, weil
  Go-Puffergrößen und Schleifengrenzen aus diesen Werten abgeleitet werden und
  ein Override sonst zu Panic oder Endlosschleife führen könnte. Der Test
  prüft diese Fälle ausdrücklich gegen den geschützten Wert 0.
- Der Differentialtest `TestAWKNumericMatchesInstalledAWK` läuft jetzt gegen
  `busybox awk` (Fallback: System-`awk`) und deckt 28 Eingaben ab. Zuvor
  verglich er gegen das jeweils installierte `awk`; gegen mawk/BusyBox schlug
  er bei `0x10` und `Infinity` fehl, weil Go gawk-Semantik nachbildete.
- Alle übrigen Differentialtests, die Original-AWK-Funktionen ausführen
  (`host_gc`, `hist_topk`, Warn-Top-K, Tooltip-Formatierer, Slot-Parität),
  laufen jetzt ebenfalls über den gemeinsamen Helfer `referenceAWK()` gegen
  BusyBox awk statt gegen das System-`awk`. Alle 40 betroffenen Tests
  bestehen; es gibt keine Skips.
- Verifiziert (BusyBox v1.36.1, Go 1.22.2): `go build`, `go vet`,
  `go test -count=1 ./...`, fokussierter Race-Lauf, `make verify-layout`,
  Shell-Syntax und Cross-Builds für arm64/armv7/mipsle-softfloat. Der
  vollständige Race-Lauf wurde nicht erneut ausgeführt.
- Weiter offen: vollständige externe Aggregator-Referenz-Seeds sowie reale
  OpenWrt-/Qualcomm-NSS-Hardwaretests. Eine vollständige 1:1-Abnahme ist damit
  nicht belegt.

## Go81-Ergänzung

- Die statische Namensauflösung bildet den `for (s in nmac)`-Walk des ersten
  `trafficchart-hosts`-AWK-Passes mit derselben BusyBox-AWK-Hash-Tabelle ab.
  Mehrere statische Hostabschnitte mit derselben MAC werden daher in derselben
  N-Zeilen-Reihenfolge verarbeitet wie im Original; der letzte Eintrag gewinnt.
- Die syntaktische MAC-Regel dieses Anzeige-Passes ist separat von der
  Geräteidentitätsprüfung. Syntaktisch gültige Null-/Multicast-MACs nehmen am
  Hash-Walk teil und werden als statische Anzeigezuordnung ausgegeben, aber
  nicht als gültige Geräte-/IP-Identitäten behandelt.
- Differentialtests vergleichen die tatsächlichen Abschnitts- und Ausgabe-
  reihenfolgen direkt mit `busybox awk`, einschließlich anonymer UCI-Abschnitte
  und umgekehrter Konfigurationsreihenfolge. Die Label-Sanitierung ersetzt wie
  BusyBox jedes ungültige UTF-8-Byte einzeln; mehrere Unicode-Fälle werden
  direkt gegen `busybox awk` differenziert.
- Verifiziert: `go test -count=1 ./...`, fokussierte Race-Tests für UCI und
  Sanitizer, `go vet ./...`, nativer amd64-Build, amd64-/arm64-Cross-Builds,
  `make verify-layout` und Shell-Syntax. Der komplette Race-Lauf sowie die
  armv7-/mipsle-Cross-Builds wurden vom Ausführungszeitlimit beendet und nicht
  als bestanden gezählt; das Go81-ZIP enthält daher keine vorkompilierten
  Binärdateien.
- Weiter offen: vollständige externe Aggregator-Referenz-Seeds sowie reale
  OpenWrt-/Qualcomm-NSS-Hardwaretests. Die übrigen Host-/Lease-Randfälle sind
  damit nicht als vollständig 1:1 bewiesen.

## Go80-Ergänzung

- `row_keep()` für Hosts verwendet bei gleichen Scores dieselbe `hseen`-
  Traversierungsreihenfolge wie BusyBox awk, und zwar getrennt für Rate- und
  Volumen-Top-K.
- Die 30 Live-Tooltip-Owner werden bei gleichen Host-Volumina in derselben
  Reihenfolge ausgewählt wie `for (k in hseen) kt_ins(...)`.
- `hist_close()` übergibt die aktuelle BusyBox-Hash-Walk-Reihenfolge an die
  History-Host-Top-K-Auswahl. Gleichstände in `hist_topk(12, 0, nc)` behalten
  dadurch dieselben Hosts; Warnungspriorität und `(other)`-Summierung bleiben
  unverändert.
- Die Order-Snapshots werden beim Live-Snapshot und unmittelbar vor dem
  Schließen eines History-Buckets synchronisiert.
- Tests decken gleiche Host-Raten, gleiche Live-Volumina, die Tooltip-Owner-
  Grenze und gleich große History-Kandidaten ab.
- Verifiziert: Go-Testsuite, Race-Tests, `go vet`, OpenWrt-Layout,
  Shell-Syntax sowie statische amd64-/arm64-/ARMv7-/MIPS-le-Builds.
- Noch offen: vollständige externe Aggregator-Referenz-Seeds und reale
  OpenWrt-/Qualcomm-NSS-Hardwaretests.

# Portierungs- und Paritätsmatrix

## Go211 – RDNS-Resolver-Tool-Parität

Der produktive `trafficchart-rdns`-Go-Worker waehlt jetzt dieselben
Systemwerkzeuge wie das Shell-Original (`dig`, `drill`, `nslookup`) in derselben
Prioritaet, verwendet `timeout 3` nur bei vorhandener Utility und uebernimmt die
jeweiligen Argument- und AWK-Ausgabepfade. Auch leere `PATH`-Komponenten,
der Shell-Default bei nicht gesetztem `PATH`, Logger-Aufrufe und die
Signal-Trap-Grenze werden angeglichen. `RDNS_SERVER`-Fallback und die
Verarbeitung der ersten PTR-Antwort sind gegen die unveraenderte Shellfunktion
unter BusyBox differenziell getestet. Die
vollstaendige RDNS- und Systemparitaet ist weiterhin nicht hardwareabgenommen;
Details: `CHANGES-Go211.md` und `PARITY-MATRIX-Go211.md`.


Diese Matrix unterscheidet **Implementierung vorhanden** von **1:1 durch
Referenz-/Hardwaretests bewiesen**. Eine Go-Datei mit ähnlicher Funktion ist
allein kein Beleg für vollständige Parität.

| Original-Komponente (`traffic-chart_original/`) | Go-/Laufzeit-Entsprechung | Status |
|---|---|---|
| `trafficchart-agg` | `aggregate.go`, `aggregate_fastpath.go`, `adaptive_poll.go`, `labelengine.go`, `conntrack*.go`, `device_identity.go`, `rates.go`, `skip_diagnostics.go` | Kern portiert; `skip_bytes`/`skip_top`/`nocount`, Legacy-Adressbereiche, ctnetlink-/Aggregator-FASTPATH (`F/Z/I/S`), adaptive Poll-Taktung, getrennte WAN-Geräteraten bei Wi-Fi und Go160-vflow-Geräteregistrierung erst bei positivem Byte-Delta ergänzt; vollständige Referenz-Seed-Parität offen |
| `trafficchart-apps` | `appstream.go`, `alerts.go` | Implementierung portiert; volle Referenzabdeckung nicht nachgewiesen |
| `trafficchart-capture` | `capture.go`, `capture_native.go`, `capture_packet_linux.go`, `packet_reassembly.go` | nativer Go-Capturepfad; Go186 portiert TLS-`dst port` und `FILTER_FULL` (TLS-Praefix `16 03` oder die originalen IPv4-/IPv6-Laengenbedingungen); Multi-Interface-Capture wird anhand `sll_ifindex` auf die konfigurierten Interfaces beschraenkt; Kernel-Paketzeitstempel via `SO_TIMESTAMPNS`; DNS 53 bleibt bidirektional; begrenzte IPv4-/IPv6-Fragment-Reassembly fuer DNS, Fragmente fuer SNI verworfen; gezielte Capture-Regressionen und Paket-Testkompilierung bestanden; Zielhardware-/Treiberverhalten offen |
| `trafficchart-demux` | In-Prozess-Dispatch in `capture_native.go` | DNS wird fuer Quell- und Zielport 53 verarbeitet; SNI nur fuer TCP-Zielports der Original-Portliste und nach `FILTER_FULL`; tcpdump-Text-/FIFO-Pipeline ist durch raw packet parsing ersetzt; Treiber-/Hardwareverhalten offen |
| `trafficchart-dns` | `dns.go`, `dns_wire.go`, `capture_packet_linux.go`, `packet_reassembly.go` | Go-DNS-/Wire-Verarbeitung; DNS/TCP-Reassembly mit begrenztem Out-of-Order-/Retransmit-Puffer; fragmentierte IPv4-/IPv6-DNS-over-UDP- und DNS-over-TCP-Pakete werden vor Transportdekodierung reassembliert; vollständige Referenzabdeckung offen |
| `trafficchart-domains` | `domains_update.go`, Cache-/Statuslogik | portiert; Update-Integration auf OpenWrt noch zu validieren |
| `trafficchart-domains-update` | `domains_update.go`, `domain_priority_linux.go` | Downloader, Lock, Parser und atomisches Publish portiert; Prozessnamen-Token, `bound_days()`-Validierung und `--watch`-Positionsargumente an Shell angeglichen; BusyBox-AWK-Differentialfixtures bytegenau geprüft; Netzwerk-/Mirror-Randfälle offen |
| `trafficchart-hosts` | `host_gc.go`, `device_identity.go`, `neigh_linux.go`, `helpers.go` | Kern portiert; jshn-`json_is_a`-Arrayabbrüche, Interface-Skip-Verhalten und `v6full()`-Stringsemantik (mapped IPv6, dotted tails, permissive Textbehandlung) abgeglichen; vollständige Runtime-/Seed-Parität offen |
| `trafficchart-common` | `config*.go`, `network_config.go`, `ubus.go`, `history*.go` | zentrale Funktionen portiert; OpenWrt-Systemintegration offen |
| `trafficchart-persist-exec` | `history_persist.go`, `persist.go` | Go212 portiert `open_source_fd()`-Verifikation ueber `/proc/self/fd/N` gegen den vorab kanonisierten Quellpfad, einschliesslich Fail-Closed bei fehlendem `/proc`; Mount-/Unmount-Zeitfenster und externe Dateisystemvarianten weiter testen |
| `trafficchart-rdns` | `rdns_cycle.go`, `rdns_lookup_linux.go`, `rdns_wire.go`, RDNS-Worker | Cache-/Zyklus-Paritaet und produktive Tool-Auswahl/Aufrufe fuer `dig`/`drill`/`nslookup` gegen Shell differenzgetestet; Timeout-Applet, Resolver-Argumente, PATH-Leerkomponenten und AWK-Ausgabeparsing angeglichen; reale OpenWrt-Applet-Versionen, Router-/NSS-Laufzeit und Hardware weiter testen |
| `trafficchart-sni` | `sni.go`, `sni_generation.go`, Capture-Parser | ClientHello-TCP-Reassembly; IPv4-Fragmente und IPv6 Fragment-Header (auch Atomic) werden wie im AWK-Original verworfen; TCP-Sequenzaddition bleibt wie im AWK oberhalb `2^32` nicht umgebrochen; NAT-/Rebind-Randfaelle weiter differenztesten |
| `trafficchart-tc` | `tc*.go`, `route_linux.go` | rtnetlink-Abfragen vorhanden; Go141 ergaenzt `tc_dev_stats`-Differentialmatrix (Root-/Backend-/Cfg-Kombinationen, MQ/CAKE-MQ/NSS) und `Sample()`-End-to-End-Topologien; Kernel-/iproute2-/NSS-spezifische Varianten bleiben offen |
| `trafficchart-v6prefixes` | `helpers.go`, `network_config.go`, `route_linux.go` | Default-Route-`dev`s, explizite `wan_dev`-Tokens und Laufzeit-`ubus`-`device`/`l3_device` wie im Original; keine zusätzliche statische UCI-Geräteableitung; fehlende Route-Maske entspricht `/128`, Masken werden wie im AWK-Original begrenzt; Router-/Prefix-Lifecycle und vollständige Referenzparität weiter offen |
| `trafficchart-wifi` | `wifi_nl80211_linux.go` | nativer nl80211-Pfad vorhanden; Treiber-/Chipset-Parität offen |
| `nss-trafficchart.qos` | `nss_qos_lifecycle_linux.go`, `nss_qos_*` | operative SQM-/NSS-Logik nach Go portiert; OpenWrt-NSS-Hardwaretest fehlt |
| `trafficchart` (init/procd) | `service_init.go` plus `openwrt/trafficchart` | Go erstellt Serviceplan; rc.common/procd-Shell-Einstieg bleibt als Plattform-ABI |
| `luci.trafficchart` | `rpcd.go` und Go-Helper-Modus | rpcd-Backend portiert; LuCI-Frontend bleibt JavaScript |
| `traffic_chart.js`, `trafficchart_config.js` | keine Go-Entsprechung | bewusst vorhandenes LuCI-Frontend; kein Backend-Portierungsziel |


## Go78-Ergänzung

- Die Tooltip-Tabellen verwenden AWK-kompatible Sloträume und LIFO-Free-Stacks:
  `mx`-Typen teilen `mxfree`, `pair` verwendet `pfree`; GC scannt numerische
  Slots aufsteigend. `host_fold()` und `dev_merge()` geben Slots nach der
  globalen Slot-Reihenfolge frei. `mx_top()` und die Go-Live-Tooltip-Reihenfolge
  behalten bei gleichen Volumina denselben Slot-Tie-Break.
- Die adaptive Tooltip-Aktualisierung verwendet `mxcnt`/`npair` (höchster je
  vergebener Slot), nicht die aktuell gleichzeitig belegte Anzahl.
- `TOOLTIP_EVERY`, `MX_MAX` und `PAIR_MAX` werden mit AWK-Zahlenkoerzierung
  gelesen. Dezimalwerte, negative Werte und numerische Präfixe bleiben erhalten;
  Kapazitäts- und `MX_MAX / 20`-/`PAIR_MAX / 20`-Vergleiche verwenden die
  ursprünglichen numerischen Grenzwerte.
- `TBL_IDLE_LONG`/`TBL_IDLE_SHORT` verwenden ebenfalls AWK-Zahlenkoerzierung.
  `IDLE_LONG_P`, `IDLE_SHORT_P` und `IDLE_MIN_P` werden mit truncation-toward-
  zero und den Original-Grace-Werten berechnet, einschließlich negativer
  Overrides. Das gilt für Host-GC sowie `mx_gc()`/`pair_gc()`.
- `tbl_full_log()` ist portiert: Poll-basiertes `TBL_LOG_POLLS`, getrennte
  Rate-Limits je Ursache und höchstens 50 Guard-Meldungen pro Prozess.
- Differentialtests führen die gelieferten AWK-Funktionen `mx_gc()`, `pair_gc()`,
  `mx_top()` und `host_gc()` direkt aus. Weitere Tests prüfen Slot-Reuse,
  Merge-Reihenfolge, numerische Konfigurationskoerzierung, negative Idle-Polls
  und Guard-Log-Drosselung.
- Verifiziert: vollständige Go-Testsuite, Race-Tests, `go vet`, OpenWrt-Layout,
  Shell-Syntax sowie statische amd64-/arm64-/ARMv7-/MIPS-le-Builds.
- Zum damaligen Go78-Stand offen; in Go79 für das OpenWrt-Ziel (BusyBox awk)
  durch die konkrete Hash-Walk-Semantik behoben. Vollständige externe
  Aggregator-Referenz-Seeds und reale OpenWrt-/NSS-Hardwaretests bleiben offen.

## Go79-Ergänzung

- `hseen`-Iteration verwendet jetzt die BusyBox-AWK-Hashreihenfolge statt Go-
  Map-Traversal: Hashfunktion mit 32-Bit-Akkumulator, 61 Start-Buckets,
  Last-insertion-first Bucket-Chains, BusyBox-Rebuild-Schwellen/Prime-Größen,
  Delete/Reinsert und die beim Start eines `for-in` kopierte Key-Reihenfolge.
- `host_gc()` verwendet diese Reihenfolge für alle drei Idle-Pässe und für jede
  erneute LRU-Auswahl. Bei gleichen `hlast[]`-Werten gewinnt exakt der erste
  Eintrag des jeweiligen BusyBox-Hash-Walks. Das Einfügen von `(other)` geschieht
  vor dem Löschen des Falt-Opfers, wie in `host_fold()`.
- `HOST_MAX / 20 + 1` wird als AWK-Fließkomma-Grenze ausgewertet. Die integer-
  Schleife faltet daher `ceil(HOST_MAX / 20) + 1` Hosts: 2 bei `HOST_MAX=20`,
  aber 27 bei `HOST_MAX=512`. `hgc_budget` bleibt die Netto-Slotreduktion.
- Differentialtests vergleichen die Hash-Walk-Reihenfolge nach Resize und
  Delete/Reinsert mit `busybox awk` und führen `host_gc()` direkt gegen 512
  gleich alte Hosts aus.
- Verifiziert: vollständige Go-Testsuite, Race-Tests, `go vet`, OpenWrt-Layout,
  Shell-Syntax und statische amd64-/arm64-/ARMv7-/MIPS-le-Builds.
- Noch offen: vollständige externe Aggregator-AWK-Seed-Parität sowie reale
  OpenWrt-/NSS-Hardwaretests.

## Go77-Ergänzung

- `host_gc()` beendet Idle-/LRU-Folding wie das Shell-Original nach
  `HOST_MAX / 20 + 1` ausgeführten `host_fold()`-Aufrufen. Go hatte zuvor
  fälschlich die Nettoabnahme der Map-Größe als Abbruchzähler verwendet.
  Weil der erste Fold bei noch nicht vorhandenem `(other)`-Eintrag einen
  neuen Slot anlegt und den gerade entfernten Slot damit nur ausgleicht,
  faltete Go in diesem Fall einen Host zu viel.
- Das zurückgegebene `hgc_budget` bleibt weiterhin die Netto-Slotersparnis
  `before - nhost`, wie im Original. Ein neuer Regressionstest mit
  `HOST_MAX=20` belegt zwei Fold-Aufrufe, einen tatsächlich freien Slot und
  die korrekte `(other)`-Summe.
- Noch offen: Bei mehreren gleich alten Kandidaten kann die konkrete
  Opferauswahl wegen AWK-Array-Reihenfolge (`for (k in hseen)`) vom Go-Map-
  Traversal abweichen. Ebenso ist die Slot-Reihenfolge von `pair_gc()` und
  `mx_gc()` noch nicht vollständig nachgebildet.

## Go76-Ergänzung

- `qr`/`qrp`/`qv`-Poolanteile bleiben in `proxySample` fractional (`float64`);
  Byte-/Paketkorrekturen tragen signierte Reste in Live-, Host-, Device-,
  History- und Rate-Zählern weiter.
- Die sichtbaren Integer-Zähler verwenden AWK-kompatible `%.0f`-Rundung
  (round-to-nearest-even); die Reste werden nicht bei jeder Teilzuordnung
  verworfen.
- `hist_topk()`-Auswahl und `(other)`-Faltung verwenden nun ungerundete
  In-/Out-Werte. Gerundet wird erst beim Erzeugen der JSON-Zeilen. Das gilt
  für App-, Host- und Device-History sowie für Live-Volume- und Tooltip-Owner-
  Auswahl.
- Ein neuer Differentialtest extrahiert und führt die echte `hist_topk()`-
  Funktion aus `trafficchart-agg` aus und vergleicht die JSON-Struktur direkt
  mit Go; zusätzliche Regressionen prüfen 0,4-Byte-Reste und gebündelte
  `(other)`-Summen.
- Noch offen: Gleichstands-/Top-K-Grenzfälle mit AWK-Array-Reihenfolge,
  vollständige externe Aggregator-AWK-Seed-Parität und echte OpenWrt-/NSS-
  Hardwaretests.

## Go74-Ergänzung

- `L2CAL`/`HMCAL` werden als Ringpuffer statt als undifferenzierte Listen
  wiederhergestellt. Bei vollem Ring wird der AWK-Schreibzeiger ausgewertet
  und in eine chronologische Go-Reihenfolge normalisiert; gespeicherte Go-
  Ringe verwenden einen dazu passenden kanonischen Zeiger.
- L2CAL- und HMCAL-Zahlenformate sind getrennt validiert und entsprechen den
  jeweiligen AWK-Regulärausdrücken. Ungültige optionale HMCAL-Daten lassen eine
  valide L2CAL-Kalibrierung bestehen. Reguläre Symlink-Ziele werden wie bei
  AWK-`getline` gelesen.
- `hm_sample()` wird wie in `cal_eval_pair()` vor `cal_sample()` und dem Update
  von `l2_est` aufgerufen; die HM-Schätzung nutzt also den vorherigen L2-Wert.
- `L2_INIT`, `L2_CANDIDATES`, `CAL_*`- und `HM_*`-Umgebungsparameter sowie
  die aus dem Startup-`INTERVAL` abgeleitete `CAL_K`-Pollzählung werden in
  `config.go` und `linkaccount.go` übernommen und durch Konfigurations- und
  Poll-Grenztests abgedeckt.

## Go73-Ergänzung

- Proxy-Pool-Lebensdauer folgt jetzt `ATTR_POLLS = max(2, int(ATTR_WIN / INTERVAL) + 1)` statt einem Sekunden-Zeitfenster; der Wert wird einmal aus dem Startup-INTERVAL berechnet.
- Beide Matching-Richtungen laufen vor `attr_expire()`. Der Grenz-Poll bietet noch die letzte Match-Chance.
- Unvollständige Conntrack-Polls zählen bei `n` mit, lösen aber wie der frühe AWK-Return selbst kein `router_attribute()`/`attr_expire()` aus.
- Pool-Samples bleiben über History-Bucket-Rotationen bis zum Poll-Expiry matchbar. Live-/kumulative Werte werden nachträglich korrigiert; 5m-/Stunden-/Tages-Hostzeilen und Relationstabellen werden nur im noch offenen Generationstoken geändert.
- Conntrack-Tuple-Reuse/CTA_ID-Wechsel trennt nur noch die Flow-Referenz; bereits gebuchte Proxy-Samples bleiben bis zur Poll-Ablaufgrenze erhalten. Ein bestätigter globaler Conntrack-Flush löscht die AWK-Poll-Pools ebenfalls nicht; nur der explizite History-Reset leert sie.
- Proxy-Umgebungswerte verwenden AWK-Zahlumwandlung statt Go-Bereichsklemmen; Dezimal-/Negativwerte, führende Zahlenpräfixe (`12.5junk` → `12.5`) und explizites `ATTR_MIN=0` bleiben wirksam. Ein Test vergleicht die Go-Konvertierung direkt mit dem installierten AWK.
- Regressionen prüfen, dass Tuple-Reuse und globaler Conntrack-Flush keine bereits gebuchten Pool-Bytes verlieren.
- Tests decken `ATTR_WIN=0`, die berechnete Poll-Grenze, Matching im letzten zulässigen Poll, Expiry danach, fehlgeschlagene Conntrack-Polls und den Schutz geschlossener History-Buckets ab.
- Die Wi-Fi-/Wired-Aufteilung übernimmt jetzt die AWK-Zwischenschritte `wifi_x`/`wired_x` einschließlich beider strikter 0,5-Byte-Schwellen; der Wert bleibt für die Paketquote bis zur Go-Counterbuchung als `float64` erhalten. Regressionen decken die Fälle 0,4 und 0,6 Byte ab.
- Die weitergehende Fractional-Counter- und History-Top-K-Parität für diese Poolreste wurde in Go76 ergänzt. Vollständige externe AWK-Seed-Parität und NSS-Hardwaretests bleiben offen.

## Go71-Ergänzung

- `adaptive_poll.go` portiert die dynamische Intervallsteuerung aus
  `trafficchart-agg`: Erhöhung um eine Sekunde bei überschrittenem
  Arbeitsbudget, Halbierung der Lücke zum Zielintervall bei niedriger Last,
  Begrenzung durch `INTERVAL_MAX` und Mindestwartezeit von einer Sekunde.
- Die historische Schlafberechnung `int(interval - work_elapsed + 0.999)`
  bleibt ausdrücklich erhalten. Auch die Centisekunden-Auflösung von
  `uptime()` über `/proc/uptime`, die AWK-Zahlumwandlung von
  `INTERVAL_MAX`/`ADAPT_BUDGET`, die anfänglichen Nullwerte in `load` und die
  Sättigungsdiagnose ab drei bzw. die einmalige Warnung beim fünften Poll
  werden nachgebildet.
- `classes.json` veröffentlicht jetzt das tatsächliche Pollintervall statt
  versehentlich `RATE_WIN` als `load.interval` auszugeben. Die UI kann damit
  ihre Pollfrequenz an die Daemon-Taktung anpassen.
- Ein fehlgeschlagener ctnetlink-Dump beendet nicht mehr den gesamten
  Aggregator-Zyklus: Go bewahrt den letzten vollständigen Flow-/Baseline-Stand,
  aktualisiert aber wie die äußere Shell-Schleife Wi-Fi, Map-Inputs, Rate-Historie,
  TC-Werte und `classes.json`. Ein erfolgreich gelesener leerer Dump bleibt
  davon getrennt und wird weiterhin als bestätigter Conntrack-Flush behandelt.
- Regressionstests decken Hoch-/Runterregelung, Dezimalgrenzen,
  AWK-Schlafrundung, Sättigungszähler, `work_ms`-Rundung und die
  `/proc/uptime`-Zeitauflösung ab. Vollständige Aggregator-AWK-Seed-Parität und
  OpenWrt-/NSS-Hardwaretests bleiben weiterhin offen.

## Go70-Ergänzung

- `domains-update` senkt seine Prozesspriorität beim Start best-effort auf nice
  19, analog zum `nice -n 19`-Reexec des Shell-Originals.
- HTTP-Zeitlimits werden pro Downloadversuch angewandt, nicht über den ganzen
  Update-Transaktionsablauf. Drei Versuche verwenden einen konstanten Abstand
  von zwei Sekunden wie das Shell-Skript.
- `domains_awkdifferential_test.go` extrahiert die drei AWK-Programme aus dem
  mitgelieferten Originalskript und führt die Original-Pipeline gegen die
  Fixtures `domains_parity_4`, `_5` und `_14` aus. Go- und AWK-Ausgaben stimmen
  bytegenau überein. Das ist gezielte Parserparität, kein Nachweis der
  vollständigen Aggregator-Parität.

## Go66-Ergänzung

- DNS-over-TCP-Reassembly puffert Out-of-Order-Segmente statt beim ersten
  Sequenzloch den Stream zu verwerfen. Überlappende Retransmits, Duplikate,
  Sequence-Wraparound und SYN/FIN/RST-Lifecycle sind getestet.
- Harte Speicherlimits: 256 Streams, 128 KiB pro Stream, 128 KiB
  Out-of-Order-Puffer, 32 Segmente und 64-KiB-Reorder-Fenster.
- Diese Änderung verbessert den nativen Capturepfad; sie ist kein Beleg für
  vollständige AWK-Parität oder Zielhardwareverhalten.

## Nachweisstatus

- `go test -count=1 ./...`, Race-Tests und `go vet` müssen pro Änderung laufen.
- `traffic-chart_original/` ist Referenzmaterial und wird nicht installiert.
- Die Parity-Seed-Suite `tools/parity/run.py` war im gelieferten Go61-Archiv
  nicht enthalten; die extern protokollierten Seeds 1–13 werden deshalb nicht
  als unabhängig erneut verifiziert gewertet.
- Native nftables-Installation, Tabellenersetzung und Rollback sowie
  Paketpfadtests liefen in einem isolierten Linux-Netzwerk-Namespace. Das ist
  kein Test der OpenWrt-NSS-Offloads.
- Der DNS-Redirect-Zweig mit `fib daddr type != local` wurde in dieser
  Testumgebung übersprungen, weil der Kernel die nftables-FIB-Expression nicht
  registriert hatte.
- Go64 ergänzte zuerst einen ctnetlink-Decode-Cache (maximal 20.000 Einträge).
  Der Fingerprint umfasst `nfgenmsg` und alle Conntrack-Attribute außer
  `CTA_TIMEOUT`; Hash-Treffer werden bytegenau verglichen. Der Cache wird nur
  nach vollständigem `NLMSG_DONE` committed.
- Go65 ergänzt die AWK-`fastv`-Zustände `F`, `Z`, `I` und `S` im Aggregator.
  Ein Treffer setzt einen bytegenauen Reader-Hit, eine vorhandene Vorpoll-
  Baseline, fehlende Pending-Attribution und geprüfte Resolver-Versionen
  voraus. Cachegenerationen werden pollweise neu aufgebaut und auf 20.000
  Einträge begrenzt; Host-/GUA-Refresh und Conntrack-Flush invalidieren sie.
- Neue Tests decken F/Z/I/S, Resolver-Retry, Pending-Schutz, NoCount,
  nicht verwendbare Reply-Tupel und Präsenz-/Rate-Abfall ab. Ein
  Snapshot-Gleichheitstest vergleicht denselben Poll mit FASTPATH an und aus. Das ist gezielte interne Paritätsabdeckung,
  ersetzt aber nicht die fehlende externe AWK-Seed-Suite.
- Go63 ergänzt gezielte Aggregator-Tests für `skip_bytes`, `skip_top`, `nocount`
  sowie Legacy-`islocal_raw()`-/`nonhost()`-Adresssemantik. Diese Tests laufen
  gegen Go-Erwartungswerte und ersetzen keinen vollständigen AWK-vs-Go-Lauf.
- Eine echte 1:1-Abnahme erfordert die vollständige Referenztest-Suite und
  Hardwaretests auf jeder unterstützten OpenWrt-/Kernel-/NSS-Kombination.

## Go67-Ergänzung

- `trafficchart-apps` berechnet `FLUSH_MS` aus dem konfigurierten Aggregator-
  `interval`: halbes Intervall in Millisekunden, mindestens 1000 ms.
- Der Go-Netify-Reader verwendete zuvor pauschal 500 ms. Das war bei der
  Standardkonfiguration (4 s) nicht AWK-kompatibel und führte zu häufigeren
  `apps.map`-/Versionsdatei-Schreibvorgängen.
- `appStream` besitzt jetzt ein konfigurierbares Flushintervall; der laufende
  Dienst liest `INTERVAL`/UCI `interval` mit Standardwert 4 und verwendet
  `max(1000 ms, interval * 500 ms)`.
- Regressionstests prüfen Default, Minimum, benutzerdefiniertes Intervall,
  ungültige Werte sowie den tatsächlichen Zeitpunkt der Map-Veröffentlichung.
- Das ist eine konkrete Verhaltenskorrektur im Netify-Apps-Port, keine
  Gesamtabnahme der AWK-Parität.

## Go68-Ergänzung

- Der laufende DNS-Capture-Reader erkennt die atomare Veröffentlichung einer
  neuen Domainliste jetzt auch dann, wenn die Ersatzdatei dieselbe Größe und
  denselben Zeitstempel wie die vorherige Datei hat. Der Reload-Vergleich
  berücksichtigt zusätzlich die Dateiidentität (`os.SameFile`).
- Das ist für den `domains-update`-Updater relevant, der `domains` per Rename
  veröffentlicht. Ohne Identitätsvergleich konnte ein gleich großer Ersatz
  auf Dateisystemen mit grober Zeitstempelauflösung bis zum nächsten
  Capture-Neustart unbemerkt bleiben.
- Ein Regressionstest ersetzt `domains` atomar durch eine andere Datei mit
  identischer Größe und identischem mtime und prüft, dass sich die
  Domainklassifikation ohne Capture-Neustart ändert.

## Go69-Ergänzung

- `go/Makefile` besitzt jetzt `make install DESTDIR=...` für ein vollständiges
  OpenWrt-Staging-Root. Es enthält `trafficchartd`, rc.common-/SQM-ABI-Adapter,
  rpcd-Symlink, LuCI-Views, Menü-/ACL-Metadaten, sysctl-Datei und
  Default-UCI-Konfiguration. Eine bereits vorhandene UCI-Konfiguration wird
  nicht überschrieben.
- Zielpfade können über Make-Variablen angepasst werden; Cross-Build-
  Umgebungsvariablen werden vom Build übernommen. Das Staging testet die
  Dateiintegration, ersetzt aber keine Ausführung auf einem OpenWrt-Router.

## Go97-Ergänzung

`RDNS_SERVER` wird jetzt bytegetreu nach dem Shell-Vertrag validiert. Das
Original akzeptiert ausschließlich ASCII-Hexziffern, `:` und `.`. Die Go-
Implementierung hatte den Wert vor der Prüfung mit `strings.TrimSpace`
normalisiert und dadurch beispielsweise `" 192.0.2.53"` fälschlich als
konfigurierten Resolver akzeptiert. Diese Eingaben müssen wie im Original als
ungültige Serverangabe gelten und auf den Systemresolver zurückfallen.

Die Normalisierung wurde sowohl am Aufruf von `makeRDNSResolver` als auch in
`makeRDNSResolverAtPort` entfernt. Regressionstests decken führende und
nachgestellte Leerzeichen, Tab und Zeilenumbruch ab. Die fokussierten RDNS-
Resolver- und DNS-Transporttests bestehen.

## Go110 – IPv6-unresolved-Staleness nach AWK-Pollgenerationen

Der Hosts-Helper-Teil `trafficchart-agg` berechnet `V6_STALE_POLLS` genau einmal
beim Start als `int(60 / INTERVAL + 0.5)` mit einer Mindestgrenze von zwei.
`write_unresolved()` und `v6_unresolved_new()` vergleichen anschliessend
`n - v6seen[k]` mit dieser festen Pollgrenze. Die bisherige Go-Implementierung
verwendete stattdessen ein festes 60-Sekunden-Zeitfenster. Bei adaptiv
verlangsamtem Polling konnten IPv6-Adressen dadurch vorzeitig aus
`unresolved_v6` verschwinden.

Go speichert `v6seen` nun als AWK-Pollgeneration und berechnet `stalePolls` aus
dem urspruenglichen Startintervall. Die strikte AWK-Bedingung `age >
V6_STALE_POLLS` bleibt erhalten: Bei exakt der Grenzgeneration ist der Eintrag
weiterhin aktiv; erst die naechste Generation entfernt ihn. Die 120-Sekunden-
`V6_FIRST_SEC`-Grenze bleibt wie im Original zeitbasiert.

Die Go-Programmreihenfolge fuehrt `RefreshHelpers()` vor `PollWithWiFi()` bzw.
`PollIncomplete()` aus. Deshalb verwendet der Helper-Refresh die bevorstehende
Generation `awkPoll+1`, entsprechend dem AWK-Original, das `n++` am Beginn der
aeusseren Schleife vor dem Helper-Refresh ausfuehrt. Der erste Beobachtungszeit-
punkt stammt ausserdem nun aus dem aeusseren Poll-Start `t0`, nicht aus dem
spaeteren Zeitpunkt der Flow-Klassifizierung.

Differential-/Regressionstests:
- `TestV6StalePollCountMatchesBusyBoxAWKInt`
- `TestV6StaleRemovalStrictGenerationMatchesAWK`
- `TestV6UnresolvedStalenessUsesStartupPollCountNotWallTime`
- `TestUnresolvedV6FirstSeenUsesOuterPollStart`

Verifiziert fuer Go110: vollstaendige Go-Testsuite, `go vet ./...`, fokussierter
Race-Lauf der IPv6-Regressionen, `make verify-layout` und
`sh -n ../openwrt/trafficchart` bestanden. Kein Binary gebaut. Dies schliesst
die hier beschriebene IPv6-Stale-Abweichung, nicht die vollstaendige
funktionale 1:1-Abnahme des gesamten Projekts.


## Go110 – ATTR_POLLS und IPv6-unresolved exakt nach AWK-Port

Der Konfigurationspfad berechnet `ATTR_POLLS` jetzt direkt aus dem originalen
AWK-Zahlenwert als `int(ATTR_WIN / INTERVAL) + 1`, einschliesslich der
Mindestgrenze 2. Die Umwandlung erfolgt vor dem Aufbau eines `time.Duration`;
dadurch werden grosse endliche Werte, die sonst an der Go-Dauergrenze
saettigen, nicht mehr zu einer kuenstlich kleinen Pollzahl. BusyBox-AWK
Differentialtests pruefen Standardwert, Bruchwerte, Null, negative Werte,
`1e12`, `1e30`, `inf` und `nan`.

Die IPv6-Aufloesungsliste verwendet jetzt dieselbe einmal beim Start berechnete
`V6_STALE_POLLS = int(60 / INTERVAL + 0.5)`-Grenze wie die Referenz. Das Alter
wird in Pollgenerationen gemessen; der strikte Vergleich entfernt erst bei
`n - v6seen[k] > V6_STALE_POLLS`. Da der Go-Dienst `RefreshHelpers()` vor
`PollWithWiFi()`/`PollIncomplete()` ausfuehrt, wertet er `awkPoll+1` aus,
entsprechend dem AWK-Inkrement `n++` vor dem Refresh. Die erste Beobachtung
kommt aus dem aeusseren Poll-Start.

Ein zusaetzlicher Direktvergleich hat geklaert, dass `write_unresolved()` und
`v6_unresolved_new()` nur `hmac` und `amac` pruefen, nicht `iidmac`. Go hatte
bislang den allgemeineren `macOf()`-Lookup verwendet und konnte deshalb
Adressen nach einer reinen Interface-ID-Inferenz zu frueh aus der aktiven
Re-Resolution-Liste entfernen. Die beiden Pfade pruefen jetzt dieselben
konkreten Tabellen wie AWK.

Verifiziert: `go test -p 1 ./... -count=1 -timeout=240s`, `go vet ./...`,
fokussierter Race-Lauf fuer numerische und IPv6-Regressionen,
`make verify-layout` und `sh -n openwrt/trafficchart`. Keine reale
OpenWrt-/NSS-Hardwarevalidierung. Diese Korrekturen schliessen die hier
beschriebenen Verhaltensunterschiede, nicht die vollstaendige 1:1-Abnahme.

## Go111 – adaptive Polling-Halbierung wie im AWK-Original

`trafficchart-agg` berechnet beim guenstigen Polling zuerst
`tgt = int(work_elapsed / (ADAPT_BUDGET * 0.5)) + 1`, danach
`step = int((poll_interval - tgt) / 2)`, begrenzt `step` auf mindestens eins,
zieht ihn vom aktuellen Intervall ab und klemmt erst das Ergebnis auf
`INTERVAL`. Der Go-Scheduler hatte `tgt` vor der Schrittberechnung auf
`INTERVAL` begrenzt. Das veraenderte die Anzahl der Halbierungsschritte, wenn
das berechnete Ziel unter der Basis lag.

Zusaetzlich verwendete Go die native `int()`-Konvertierung. Bei `ADAPT_BUDGET`
als `Infinity` oder `NaN` wich das von BusyBox-AWK ab: `int(NaN/Inf)` liefert
auf dem Zielsystem `LONG_MIN`; dieser Wert erzeugt einen sehr grossen
Halbierungsschritt, worauf das Intervall direkt auf `INTERVAL` zurueckfaellt.

Go berechnet `tgt` und `step` jetzt mit `busyBoxAWKInt()` und fuehrt die
Begrenzung in derselben Reihenfolge aus. Eine Ueberlauf-Schutzbedingung setzt
das Basisintervall direkt, wenn der AWK-Schritt groesser als die verbleibende
Intervallluecke ist, statt eine `time.Duration`-Multiplikation ueberlaufen zu
lassen.

Differentialtest `TestPollSchedulerCheapTargetMatchesBusyBoxAWK` vergleicht
BusyBox und Go fuer regulaere Budgets, Ziele unterhalb des Basisintervalls,
`Infinity` und `NaN`. Der bisherige NaN-Test erwartet jetzt die vom Original
vorgegebene sofortige Rueckkehr zum Basisintervall.

## Go112 – Sleep-Intervall mit BusyBox-nativem int()

Der AWK-Hauptloop berechnet `sleep_for = int(poll_interval - work_elapsed +
0.999)` und begrenzt anschliessend jeden Wert kleiner eins auf eine Sekunde.
Go verwendete zuvor `math.Trunc()` und konvertierte danach in die 64-Bit-
`time.Duration`. Auf 32-Bit-Routern war dies nicht dieselbe Operation wie der
native 32-Bit-`long`-Rueckgabewert von BusyBox-awk: Ein Sleep-Intervall ausserhalb
der Integerbreite muss zuerst auf `LONG_MIN` ueberlaufen und danach auf eine
Sekunde geklemmt werden.

`PollScheduler.Finish()` verwendet jetzt `busyBoxAWKInt()` vor dem
Mindestwert-Clamp. `TestPollSchedulerSleepIntUsesBusyBoxNativeWidth` vergleicht
die Sleep-Berechnung direkt mit BusyBox-AWK bei einem maximalen
`time.Duration`-Intervall. Damit bleibt die Umwandlung auch beim 32-Bit-Cross-
Build an die native Go-`int`-/BusyBox-`long`-Breite gebunden. Auf 64-Bit-Hosts
wird ein gueltiger AWK-Sekundenwert, der als Nanosekunden die Go-
`time.Duration`-Grenze ueberschreitet, auf `MaxInt64` Nanosekunden gesaettigt.


## Go113 – DNS_IFACE=any und SNI-Proxy-Ausnahme

- `trafficchart-capture` fragt fuer lokale Proxy-Hosts exakt `ip addr show dev
  "$iface"` fuer jeden konfigurierten Eintrag ab. Bei `DNS_IFACE=any` ist `any`
  ein libpcap-/tcpdump-Pseudodevice; `ip addr show dev any` liefert keine
  Adressen. Damit bleibt `SNI_PROXY_FILTER` im Shell-Original leer.
- Go hatte bei `any` zuvor alle Interface-Adressen aufgeloest und damit
  zusaetzlich lokale Proxy-Verbindungen von der SNI-Verarbeitung ausgeschlossen.
- `captureInterfaceAddresses()` liefert fuer das alleinige `any` jetzt wie die
  Shell keine Proxy-Adressliste. Explizit konfigurierte Interfaces behalten
  weiterhin die gefilterte Address-Ermittlung.
- `TestCaptureInterfaceAddressesAnyMatchesLegacyProxyExclusion` fuehrt den
  tatsaechlichen Shell-Capture-Konfigurationspfad mit `DNS_IFACE=any`,
  `ATTR_PORTS=443` und einem kontrollierten `ip`-Stub aus; es prueft den
  erzeugten `SNI_PROXY_FILTER` und die Go-Auswahl.
- Diese Aenderung schliesst genau diese `any`-Sonderfallabweichung. Die
  vollstaendige Capture-/DNS-/SNI-Referenzparitaet und OpenWrt-/NSS-Hardwaretests
  bleiben weiter offen.
