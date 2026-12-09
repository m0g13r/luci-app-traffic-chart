## Go210 – Domain-Updater: Prozessunterbrechung und Wiederanlauf

Go210 portiert die Signal- und Crash-Semantik des zweistufigen Publish-Ablaufs.
Das Arbeitsverzeichnis und die Signal-Trap-Grenze folgen jetzt der Reihenfolge
des Shell-Originals. Bei SIGINT/SIGTERM/SIGHUP wird nach gesetztem RUNNING-State
der originale FAILED-Text geschrieben, Exitstatus 143 geliefert und das
Arbeitsverzeichnis entfernt. Ein Signal nach dem erfolgreichen OK-State behaelt
diesen Status bei und beendet den Prozess ebenfalls mit 143. Der Abbruch-Cleanup
ruft – wie das Shell-`trap` – keinen zusaetzlichen Logger auf und rollt eine
bereits publizierte erste Datei nicht zurueck.

Ein SIGKILL zwischen den beiden Renames bleibt uncatchable: Das neue
Domain-Regelwerk kann bereits live sein, waehrend die alten Gruppen erhalten
bleiben; der State bleibt RUNNING und die Backups bleiben in TMPDIR. Der
naechste Start fuehrt wie das Original **keine automatische Crash-Recovery**
aus, sondern startet eine frische Update-Transaktion und laesst das verwaiste
Crash-Arbeitsverzeichnis unangetastet. Zwei neue chroot-E2E-Tests vergleichen
SIGTERM/SIGKILL, den nachfolgenden Start und den SIGTERM-Zeitpunkt nach dem
OK-State direkt mit dem unveraenderten Shell-Updater.

Verifiziert: gezielte Updater-/Publish-/Signal-E2E-Tests, gezielte Race-Tests
der Signal-E2E-Faelle, Daemon-Tests, Testkompilierung aller Pakete, Vet, Build,
amd64/arm64/armv7/MIPSLE-Cross-Builds, OpenWrt-Layout, Shellsyntax und
Install-Staging. Ein breiter kombinierter Domain-Testlauf ueberschritt das
Zeitlimit; volle `go test ./...`, breite Race- und Router-/NSS-Hardwareabnahme
bleiben offen. Details: `CHANGES-Go210.md`.

---

## Go209 – Domain-Updater: Fortschrittsausgabe und Publish-E2E-Paritaet

Go209 schliesst weitere sichtbare Unterschiede im vollstaendigen
Domain-Updater-Ablauf. Der Go-Updater schreibt jetzt die originalen
Fortschrittsmeldungen nach Download/Checksumme sowie nach Parser-Stufe 1,
Stufe 2 und abgeschlossener Verarbeitung. Der Stufe-1-Zaehler misst wie
`wc -l` die physischen AWK-Ausgabezeilen vor der spaeteren Filterung. Auch der
rohe mehrzeilige `old_count`-Text wird in der Startmeldung erhalten.

Nach erfolgreichem Publish verwendet Go jetzt die originale Abschlussmeldung
auf stdout und den originalen `logger -t trafficchart`-Eintrag; die vorherige
Go-spezifische stderr-Diagnose entfaellt.

Neue End-to-End-Abdeckung vergleicht den unveraenderten Shell-Updater und Go
bei Fehlern des ersten (`domains.new`) und zweiten (`groups.new`) Rename.
Verglichen werden Exitstatus, stdout, stderr, FAILED-State, Dateiinhalte,
Modi, mtime und Workspace-Cleanup. Die Backup-Verzeichnisfaelle vergleichen
jetzt ebenfalls die vollstaendige stdout-Spur und sichern damit den
mehrzeiligen BusyBox-`wc`-Fehlerfall ab.

Verifiziert: fokussierte Domain-Updater-/Downloader-/Parser-Testgruppe,
Erfolgs- und Publish-Fehler-E2E, gezielter Race-Lauf der Transaktionsfaelle,
Daemon-Tests, Testkompilierung aller Pakete, Vet, Build, vier Cross-Builds,
OpenWrt-Layout, Shellsyntax und frisches Install-Staging. Der breite Race-Lauf
und `go test ./...` wurden nicht vollstaendig abgeschlossen; Router-/NSS-
Hardwaretests bleiben offen. Details: `CHANGES-Go209.md`.

---

## Go208 – Domain-Updater: Publish-Reihenfolge und Rollback-Fehlerpfade

Go208 gleicht die Staging-/Backup-/Publish-Reihenfolge an das Shell-Original an:
beide Dateien werden zuerst erzeugt, nur `domains.new` wird vor dem Backup
chmodt, die Domain-Datei wird verschoben, und erst danach wird `groups.new`
chmodt und verschoben. Ein fehlgeschlagener erster Rename loest jetzt ebenfalls
`restore_previous_database()` aus. Backup-, Publish- und Rollback-Fehler
verwenden die originalen FAILED-Meldungen; fehlende vorherige Dateien werden
beim Rollback wieder entfernt. `cp -p`, `chmod`, `mv -f` und `rm -f` werden ueber
die vorhandenen System-Applets ausgefuehrt, damit Diagnose und Applet-Verhalten
erhalten bleiben.

Auch `old_count` folgt jetzt der Shell-Kette `[ -r ]` / `wc -l` / `|| echo 0`.
Der rohe Command-Substitution-Text bleibt fuer State-Datei und den numerischen
`test -eq`-Vergleich erhalten; so wird sogar der mehrzeilige Verzeichnis-
Fehlerfall des BusyBox-`wc` reproduziert. Backup-E2E, erster/zweiter Rename,
Gruppen-chmod, fehlende alte Datei und unvollstaendiger Rollback sind separat
differenziell abgesichert.

Der fokussierte Updater-/Publish-Block, gezielte Race-Tests, Daemon-Tests,
Testkompilierung, Vet, Build, vier Cross-Builds, OpenWrt-Layout, Shellsyntax und
Install-Staging bestanden. Ein breiterer kombinierter Domain-Testfilter lief
ins Zeitlimit; vollstaendige `go test ./...`, breite Race- und Router-/NSS-
Hardwareabnahme bleiben offen. Details: `CHANGES-Go208.md`.

---

## Go207 – Domain-Updater: SHA-256- und Publish-Transaktion

Go207 gleicht die Pruefsummenpruefung an die originale `sha256sum | awk`
Pipeline an: `sha256sum` muss vorhanden sein, der Digest wird als kleingeschriebener
Text exakt verglichen, und fehlende bzw. ungueltige Werkzeuge erzeugen denselben
FAILED-State. Die Publish-Dateien erhalten auch bei `umask 077` explizit Modus
`0644`. Backup und Rollback bewahren die von BusyBox `cp -p` kopierten
Dateimetadaten; ein injizierter Fehler beim zweiten Rename prueft die
Wiederherstellung beider alten Dateien. Details und Testnachweise:
`CHANGES-Go207.md`.

Der fokussierte Domain-Updater-/Downloader-/Parser-Testblock, die gezielten
Race-Tests, Daemon-Tests, Testkompilierung aller Pakete, Vet, Build, vier
Cross-Builds, OpenWrt-Layout, Shellsyntax und Install-Staging bestanden. Der
breite Race-Lauf ueberschritt das aeussere Zeitlimit; `go test ./...` und
Router-/NSS-Hardwareabnahme bleiben offen.

---

## Go206 – Domain-Updater: ungültige Retry-Konfiguration und jsonfilter

Go206 schliesst die beiden in Go205 noch offenen Downloader-Randfälle. Bei
`FETCH_TRIES=0` oder ungültigen Werten werden die originalen BusyBox-ash-
Diagnosen und der Shell-`||`-Kontrollfluss nachgebildet: kein Downloader-Aufruf,
`fetch.detail`, FAILED-State, Logger-Pfad und Exitstatus 1. Release-Asset-IDs
werden mit den originalen `jsonfilter -i ... -e ...`-Ausdrücken gelesen;
stderr/Exitstatus und Command-Substitution-Trim entsprechen dem Shell-Skript,
und ID-Texte werden nicht numerisch normalisiert.

Die vollständige Domain-Updater-Testgruppe besteht mit und ohne Race Detector;
Updater-Erfolgs- und Invalid-Retry-E2E wurden separat gegen das Original
verglichen. Vet, Build, Testkompilierung, vier Cross-Builds, OpenWrt-Layout,
Shellsyntax und Install-Staging bestanden. `go test ./...` und ein breiter RPC-
Testlauf wurden nicht abgeschlossen. Live-OpenWrt-Utility-/Netzwerktests und
Router-/NSS-Hardwareabnahme bleiben offen. Details: `CHANGES-Go206.md`.

---

## Go205 – Domain-Updater: Originale Downloader-Fallback-Kette

Der Go-Updater verwendet jetzt nicht mehr `net/http`, sondern die originalen
OpenWrt-Programme. Release-Metadaten folgen `uclient-fetch` → `wget` → `curl`;
Assets folgen `uclient-fetch` → `curl` (ohne wget). Argumente, Accept-Header,
100-Sekunden-Timeout, 64-MiB-Dateilimit, `sleep 2` nach fehlgeschlagenen
Versuchen und `fetch_note()`-/`fetch.detail`-Diagnosen sind gegen die
unveraenderten Shell-Funktionen unter BusyBox differenziell getestet. Die
Groesse innerhalb von `fetch_note()` wird ebenfalls mit `wc -c` bestimmt,
einschliesslich des Verzeichnis-/Read-Error-Verhaltens. Auch der NUL-Sonderfall
von BusyBox-`cut -c` ist bytegenau nachgebildet. TLS-Hinweise verwenden
ASCII-C-Locale-Faltung wie `grep -qiE`. Die Shell-nahe Asset-ID-Aufloesung ueber `jsonfilter` ist im
Folgeschritt Go206 explizit differential abgesichert.

Die Test-Referenz verwendet BusyBox-Applets fuer `sed`, `cut`, `grep`, `tail`,
`tr`, `wc`, `sleep`, `timeout` und `rm`; Fake-Downloader vergleichen
Werkzeugreihenfolge, argv, Retries, Exitstatus, stderr und heruntergeladene
Bytes. Zusaetzlich wurde die geerbte `ulimit -f 131072`-Begrenzung getestet.

Der fokussierte Updater-/Downloader-/Parser-Block, der gezielte Downloader-
Race-Lauf, RPC-End-to-End-Regressionen sowie separate History-/Persistence-
Regressionen, `go vet`,
Projekt-Testkompilierung, Build, vier Linux-Cross-Builds, OpenWrt-Layout,
Shellsyntax und Install-/chroot-Dispatch bestanden. Die vollstaendige
`go test ./...`-Suite und der breite Race-Lauf sind nicht abgeschlossen.

Offen bleiben insbesondere Live-Netzwerk-/TLS-/Redirecttests mit den konkret
installierten OpenWrt-Werkzeugversionen sowie Router-/NSS-Hardwareabnahme.
Details:
`CHANGES-Go205.md`.

---

## Go204 – Domain-Updater: getrennte AWK-Pipelines und Parser-Randfaelle

`compileDomainList()` bildet die drei getrennten Originalauswertungen `p1.awk`,
`re.awk` und Gruppen-AWK unabhaengig voneinander ab. Der Parser erhaelt CR bei
CRLF-Records, bildet die BusyBox-AWK-Zahlenkonvertierung fuer Dezimal-/Hexwerte,
Exponenten, `Inf`/`NaN` und signed-32-bit-`%d` nach und bewahrt die
abweichende Quote-/Whitespace-Semantik der drei Namensparser. `FETCH_TRIES` und
die feste 100-Sekunden-Downloadgrenze entsprechen dem Original.

Elf Differentialfixtures stimmen bytegenau mit den unveraenderten BusyBox-
AWK-Bloecken und deren Shell-Pipeline-Ausgabe ueberein. Die neuen Fixtures 15
und 16 sichern numerische AWK-Grenzfaelle und unquoted `name:`-Werte mit
abschliessenden Leerzeichen ab. Der vollstaendige Domain-Updater-E2E-Test,
der gezielte Race-Test, Vet, Projekt-Testkompilierung, Build, OpenWrt-Layout,
POSIX-/BusyBox-Shellsyntax, vier Cross-Builds und Install-Staging bestanden.
Die vollstaendige Projekttestsuite und der breite Race-Lauf sind nicht
abgeschlossen. Die Shell-Downloader-Fallback-Kette
`uclient-fetch`/`wget`/`curl` und die vollstaendige Downloader-Fehlerdiagnose
bleiben offen. Details: `CHANGES-Go204.md`.
---

## Go203 – rpcd `update_domains` / `restart` und Updater-Lebenszyklus

Beide mutierenden RPC-Bloecke laufen End-to-End gegen das unveraenderte
BusyBox-Shell-Original. Geprueft werden feste Pfade, `umask 077`, sichere
Runtime-Verzeichnisvorbereitung, Log-Modus/Trunkierung, Hintergrund-`exec`-Fehler,
JSON/Exitstatus und der asynchrone Init-Restart einschliesslich Prozessgruppe und
Session. Das OpenWrt-Init-Skript startet jetzt nur noch den originalen
`--watch`-Dienst oder einen erforderlichen einmaligen Cache-Bootstrap; ein
manueller RPC startet den festen Updater-Pfad direkt.
Details: `CHANGES-Go203.md`.

## Go202 – rpcd `get_domain_groups` End-to-End

Der vollstaendige `get_domain_groups`-Block wird als unveraendertes BusyBox-
Shell-Original gegen das Go-RPC-Binary verglichen. Geprueft werden der fest
verdrahtete `/tmp/trafficchart-db/groups`-Pfad (ohne `TC_DOMAIN_GROUPS`-Override),
exakte JSON-Feldreihenfolge, AWK-Filter, Sortierung/Deduplizierung, fehlende und
unlesbare Dateien, Symlinks sowie der Verzeichnis-/Read-Error-Fall.
Details: `CHANGES-Go202.md`.

## Go201 – rpcd `get_domain_status` und `reset_history` End-to-End

Beide vollstaendigen RPC-Bloecke werden als unveraendertes BusyBox-Shell-
Original gegen das Go-RPC-Binary verglichen. `get_domain_status` prueft die
fest verdrahteten `/tmp`- und `/var/run`-Pfade, Shell-`sed`-/`printf`-Semantik,
Escaping, Lock und Zeittext. `reset_history` prueft Prozessidentitaet,
wortgetreuen PID-Pfad, Runtime-Verzeichnisrechte, atomaren Request-Token,
ACK-Reihenfolge, Exitstatus und den vollstaendigen 24-Sekunden-Timeout.
Details und Grenzen: `CHANGES-Go201.md`.

---

## Go200 – End-to-End-Differential `luci.trafficchart get_stats`

Das unveraenderte rpcd-Skript laeuft unter BusyBox gegen `runRPCDMethod`
(History: 6 Dateisaetze x 37 Requests, Live: 13 Zustaende x 4 Requests; mit
echtem jshn). Korrigiert: `"history"`-Tor nach Teilstring, jshn-Auslese der
Requests, exakte Ausgabetexte (`{"error": "..."}`) und kein zusaetzliches `\n`
beim Durchreichen von `classes.json`. Details: `CHANGES-Go200.md`.

---

## Go199 – Spaet eintreffende apps.map-Labels

Siehe `CHANGES-Go199.md`. Keine Abweichung gefunden; Harness um Per-Poll-
Vorbereitung ergaenzt. Keine vollstaendige 1:1-Paritaet belegt.

---

## Go198 – APP_HOLD/GONE_GRACE unter gesteuerter Uhr

Siehe `CHANGES-Go198.md`. Keine Abweichung gefunden; Harness mit steuerbarer
Uhr ergaenzt. Keine vollstaendige 1:1-Paritaet belegt.

---

## Go197 – Verifikationsabschluss fuer Go196

Siehe `CHANGES-Go197.md`. Keine vollstaendige 1:1-Paritaet belegt.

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

Go195 behaelt einen bereits erkannten Archivkonflikt ueber fehlgeschlagene
Kompaktierung und Re-Attach hinweg. Ein nachtraeglicher Vergleich ohne
Zeitstempelueberlappung darf den noch erforderlichen Replace-Auftrag nicht
verlieren. Ausserdem werden nach Attach-/Mount-/Flush-Fehlern die
`pending`-Zaehler ueber alle Ziele und alle History-Tiers neu berechnet, auch
wenn ein Mehr-Tier-Flush vor spaeteren Tiers abbricht.

Differentialtests: `TestPersistenceAttachPreservesPendingConflictCompactionLikeShippedAWK`
und `TestPersistencePartialTierFailureRecountsAllPendingLikeShippedAWK`, beide
gegen die unveraenderten BusyBox-AWK-Funktionen. History-/Persistence-Filter,
Race-Tests, Daemon-Tests, Testkompilierung, fokussiertes Vet, Build,
Cross-Builds amd64/arm64/armv7/MIPSLE-softfloat, OpenWrt-Layout und
Init-Shellsyntax bestanden. Die vollstaendige `go test ./...`-Suite
ueberschritt das Fuenf-Minuten-Limit; Hardware- und vollstaendige Paritaets-
abnahme bleiben offen. Details: `CHANGES-Go195.md`.

---

## Go194 – History-Trim synchronisiert Persistence-Marker

Go194 gleicht `hist_trim()` auch in der Persistence-Buchhaltung an: Beim
Attach/Merge werden nur Marker fuer Archivzeitstempel behalten, die das
Runtime-`HistoryKeep`-Fenster ueberleben. Bei spaeteren History-Appends werden
Marker fuer jede getrimmte Zeile aus allen Zielen geloescht. Auch der
AWK-Sonderfall eines getrimmten Datensatzes mit doppeltem Zeitstempel bleibt
erhalten: Der Marker wird geloescht, selbst wenn ein gleichnamiger Zeitstempel
noch in einer anderen behaltenen Zeile vorkommt.

Differentialtest: `TestPersistenceSavedTimestampMarkersFollowHistoryTrimLikeShippedAWK`
mit unveraendertem BusyBox-AWK-`hist_trim()`. History-/Persistence-Testfilter,
gezielter Race-Test, Daemon-Tests, fokussiertes Vet, Build, OpenWrt-Layout,
Shellsyntax und gofmt bestanden. Gesamtsuite, breiter Race-Lauf,
Cross-Architekturen und Hardwareabnahme bleiben offen. Details:
`CHANGES-Go194.md`.

---

## Go193 – Persistence-Startretry und finaler Shutdown-Attach

Go193 korrigiert zwei Retry-Abweichungen gegen `trafficchart-agg`: Der Startup-
Attach behaelt die 300-Sekunden-Frist bei Datei-/Archivfehlern, statt sie in
`InitPersistence()` auf 60 Sekunden zu verkuerzen. Beim finalen Shutdown wird
ein mount-wartendes Ziel sofort erneut geprueft; ein Ziel mit vorherigem
Filesystemfehler wird wie in `hist_final()` nicht erneut angehaengt. Beide
Entscheidungen sind direkt gegen extrahierte BusyBox-AWK-Originalfunktionen
differential getestet. Details: `CHANGES-Go193.md`.

Verifiziert: History-/Persistence-Testfilter, beide neuen Differentialtests mit
Race Detector, Daemon-Pakettests, `go vet`, Build, OpenWrt-Layout und
Init-Shellsyntax. Die vollstaendige interne Paketsuite, der breite Race-Filter
und der Cross-Build ueber amd64 hinaus bleiben unbestaetigt.

---

## Go192 – atomarer Persistence-Attach und physische JSONL-Zeilenzaehlung

Go192 liest beim Attach alle aktivierten externen Archive und Runtime-Mirrors
vor dem ersten Merge und bewahrt beim Append die physische JSONL-Zeilenanzahl
getrennt von eindeutigen Zeitstempelmarkern. Details: `CHANGES-Go192.md`.

---

## Go191 – History-JSONL-Zeilengrenzen und Persistence-Restore

Go191 korrigiert den produktiven History-JSONL-Reader: Er trimmt Datensaetze
nicht vor `hist_valid()`, ueberspringt keine Leerzeilen und normalisiert CRLF
nicht. Der Reader entfernt nur LF, behaelt CR bei CRLF-Zeilen und hat kein
kuenstliches 4-MiB-Scannerlimit. Das entspricht dem Originalaggregator, der nur
den Zeilentrenner entfernt und Whitespace-Praefixe/-Suffixe, CRLF-Reste sowie
Leerzeilen als Archivfehler behandelt.
Differentialtest: `TestPersistedHistoryJSONLLineBoundariesMatchShippedBusyBoxAWK`.

Zusaetzlich vergleicht `TestAggregatorSeedPersistenceRestoreMatchesShippedTrafficchartAggUnderBusyBox`
den Start-/Restore-Pfad mit einem tatsaechlich konfigurierten Ziel unter
`/tmp/mnt`, einschliesslich aller drei History-Tiers und des ausgelieferten
Persistence-Helfers. Das belegt nur Restore-Paritaet, nicht den vollstaendigen
Ziel-Schreib-/Retry-/Unmount-Zyklus. Vollstaendige funktionale 1:1-Paritaet ist
weiterhin nicht abgenommen. Details: `CHANGES-Go191.md`.

---

## Go190 – Seed-Vergleich `load`/`persist`, BusyBox-Testumgebung

Siehe `CHANGES-Go190.md`. Tests, die `tc`/`ip`/`grep` per PATH-Stub ersetzen,
brauchen ein BusyBox ohne Applet-Bevorzugung (`go/scripts/build-test-busybox.sh`);
mit dem Ubuntu-`busybox-static` werden sie mit Begruendung uebersprungen.
Keine vollstaendige 1:1-Paritaet belegt.

---

## Go189 – `rate`- und `top_flows` im Seed-Differential

Die Aggregator-Seed-Harness vergleicht jetzt auch die deterministischen
`rate`-Felder und die `top_flows`-Menge. Korrigiert: `un_rx_conf`/`un_tx_conf`
sind ohne TC-Daten `0` (nicht `1`), und die `port`-Spalte ist bei portlosen
Protokollen (ICMP, ICMPv6, GRE, ...) leer statt `"0"`. Zwei Shell-Differentialtests
(`TestTCSampleMatchesShippedTrafficchartTC`, `TestPPEWANFilter...`) scheitern in
der Pruefumgebung auch auf Go188 und sind nicht als bestanden ausgewiesen.
Details: `CHANGES-Go189.md`.

---

## Go188 – Persistence-Retry-Timer unabhaengig vom Flushintervall

Go188 portiert die getrennten Retry-Fristen aus `persist_tick()` in den
produktiven Go-History-Store: 30 Sekunden bei fehlendem Mount, 300 Sekunden bei
Attach-/Filesystemfehlern und 60 Sekunden nach Schreibfehlern. `PERSIST_SEC`
steuert jetzt nur noch den periodischen Flush bereits angebundener Ziele.
Nach erfolgreicher Wiederanbindung wird sofort geflusht. Die unveraenderten
AWK-Funktionen `persist_tick()` und `persist_fail()` werden unter BusyBox-AWK
als Referenz ausgefuehrt. Details: `CHANGES-Go188.md`.

Verifiziert: BusyBox-AWK-Retry-Referenz, History-/Persistence-Tests mit und
ohne Race Detector, Kompilierung aller Pakete, `go vet ./...`, statische
Builds amd64/arm64/armv7/MIPSLE-softfloat, OpenWrt-Layout und Shellsyntax.
Die uneingeschraenkte Projekttestsuite und Hardwareabnahme bleiben offen.

---

## Go187 – strikte History-Archivvalidierung portiert

Go187 gleicht den produktiven History-Archiv-Reader an `hist_valid()` im
Originalaggregator an: feste Feldreihenfolge, kompaktes JSON-Format,
Steuerbyte-/Backslash-Pruefung, nichtleere Map-Keys und die erlaubten
App-/Host-/Device-Tupelformen. Dreizehn Fixtures vergleichen Go direkt mit den
aus `trafficchart-agg` extrahierten BusyBox-AWK-Funktionen. Der bestehende
Tooltip-History-Test validiert die Original-JSON-Zeile statt einer neu
serialisierten Map. Details: `CHANGES-Go187.md`.

Verifiziert: 13/13 BusyBox-Differentialfixtures, History-/Persistence-Tests
mit und ohne Race Detector, Projekt-Testkompilierung, `go vet ./...`, statische
Linux-Builds amd64/arm64/armv7/MIPSLE softfloat, OpenWrt-Layout und Shellsyntax.
Der uneingeschraenkte Projekt-Testlauf ueberschritt das aeussere Zeitlimit;
Gesamtsuite und reale Hardwaretests bleiben offen.

---

## Go186 – nativer DNS/SNI-Capturefilter aus `trafficchart-capture` portiert

Go186 uebernimmt den originalen `FILTER_FULL`-Vertrag in den produktiven
Go-AF_PACKET-Pfad: TLS-Portfilter sind zielgerichtet (`dst port`), DNS-Port 53
bleibt in beiden Richtungen aktiv, und der SNI-Parser erhaelt nur Pakete, die
den unveraenderten IPv4-/IPv6-Handshake- oder 600-Byte-Laengenbedingungen des
Shell-Filters entsprechen. Die In-Process-Demux-Logik trennt DNS und SNI ohne
tcpdump-Text-FIFOs. Details: `CHANGES-Go186.md`.

Verifiziert: fokussierte Capture-/DNS-/SNI-Tests mit und ohne Race Detector,
Projekt-Testkompilierung, `go vet ./...`, OpenWrt-Layout, BusyBox-Shellsyntax
und statische Builds amd64/arm64/armv7/MIPSLE softfloat. Der breite kombinierte Capture-/SNI-/
DNS-Testsuchlauf ueberschritt 300 Sekunden und gilt nicht als bestanden;
Gesamtsuite, MIPSLE und reale Hardwaretests bleiben offen.

---

## Go185 – Aggregator-Start-/Stop-Lifecycle in Go portiert

Go185 uebernimmt jetzt auch den Prozessgeneration-Vertrag des alten
`trafficchart-agg`: beim Start auf eine flushende Vorversion warten,
`stop.req`/`reset.req` vor der neuen Generation bereinigen, PID-Eigentum
waehrend der Laufzeit pruefen und das Stop-Protokoll nach dem aktuellen
Poll-Intervall finalisieren. PID-Cleanup ist generationsgeschuetzt, damit ein
alter Prozess nicht die PID-Datei seines Nachfolgers entfernt. Details und
Regressionen stehen in `CHANGES-Go185.md`.

Verifiziert: `go test ./cmd/trafficchartd -count=1`; die volle Projektsuite,
projektweites `go vet`, Cross-Architekturen und Hardwareabnahme bleiben offen.

---

## Go184 – Domain-Watcher-Intervall validiert den Rohwert wie BusyBox-Shell

Der Shell-Watcher akzeptiert `TC_DOMAINS_CHECK_INTERVAL` nur als unveraenderte
Folge von ASCII-Ziffern. Go trimmt jetzt keine umgebenden Leerzeichen mehr:
`" 30"` und `"30 "` fuehren wie im Original zum Sechs-Stunden-Default statt zu
einem 30-Sekunden-Takt. Ein neuer Test extrahiert die beiden `WATCH_INTERVAL`-
Zeilen aus dem ausgelieferten Shell-Original und vergleicht zehn Faelle unter
BusyBox `ash` mit Go. Vor dem Fix waren genau die beiden Whitespace-Faelle rot;
danach bestehen alle zehn.

Verifiziert: Domain-Update-/Watcher-Testfilter, 10/10 BusyBox-Differentialfaelle,
gezielter Race-Lauf, Paket-Testkompilierung, `go vet ./internal/traffic`,
`gofmt` und statischer Linux/amd64-Build. Die paketuebergreifende
Testkompilierung ueberschritt das aeussere Zeitlimit; vollstaendige Suite,
Cross-Architektur und Hardwareabnahme bleiben offen. Details:
`CHANGES-Go184.md` und `PARITY-MATRIX.md`.

---

## Go183 – WAN-Resolver-Argumente exakt wie die Shell behandeln

Go183 korrigiert den letzten in der WAN-Resolver-Matrix markierten
`tc_detect_wan_dev()`-Fall: Der gesamte konfigurierte `wan_dev`-Wert wird wie im
Original als ein Argument behandelt. Go entfernt keine fuehrenden oder
nachgestellten Leerzeichen vor `tc_dev_of()`/ubus. Ein BusyBox-Differentialtest
reproduziert den vorherigen Fehler (` eth0 `: Go181/182 waehlt `eth0`, das
Original faellt auf die Default-Route `eth1` zurueck) und besteht nach dem Fix
mit 4/4 Faellen.

Verifiziert: fokussierte TC-/PPE-/WAN-Tests mit Race Detector, 14 Default-Route-
Fixtures, 4 Shellwort-Fixtures, Projekt-Test-Compile, `go vet`, statischer
amd64-Build und OpenWrt-Layout. Der vollstaendige `internal/traffic`-Lauf
ueberschritt das Zeitlimit; Gesamtsuite und Hardwareabnahme bleiben offen.
Details: `CHANGES-Go183.md` und `PARITY-MATRIX.md`.

---

## Go182 – PPE-WAN-Filtertext exakt case-sensitive wie BusyBox-Grep

`tc_ppe_find_wan()` verwendet case-sensitive `grep -Fq` fuer `dst_mac` und
case-sensitive `grep -Eq` fuer `skbedit priority`. Go181 kleinschrieb Filter
und Sysfs-MAC und verwendete `(?i)` fuer die Priority-Regel; dadurch konnte Go
PPE-WAN-Treffer liefern, die das Original ablehnt. Go182 entfernt diese
Normalisierung. Ein neuer BusyBox-Differentialtest prueft sechs Faelle,
einschliesslich Gross-/Kleinschreibung, MAC-Textgleichheit und `0x08`.

Verifiziert: 6/6 Differentialfaelle, derselbe Test mit Race Detector,
fokussierte PPE-/TC-Referenztests, Projekt-Test-Compile, `go vet`,
OpenWrt-Layout, Shell-Syntax und `gofmt`. Der amd64-Cross-Build wurde erstellt;
der gesamte Cross-Build-Lauf ueberschritt beim naechsten Architektur-Build das
aeussere Zeitlimit. ARM64/ARMv7, vollstaendige Projektsuite und Hardwaretests
sind nicht als bestanden ausgewiesen. Details: `CHANGES-Go182.md`.

---

## Go181 – DNS-/SNI-Map-Lifecycle nach Host-Refresh

Nach jedem erfolgreichen Host-Refresh setzt Go jetzt wie das Shell-/AWK-
Original die drei DNS-/SNI-Commitmarker zurueck. Damit werden `dns.map`,
`dns.old` und `sni.map` beim naechsten Loader-Durchlauf auch dann erneut
eingelesen, wenn ihre `.ver`-Inhalte gleich geblieben sind. Fehlgeschlagene
Host-Refreshes lassen die Marker unberuehrt. Ein BusyBox-AWK-Differentialtest
prueft den Originalfunktionsaufruf, neue Map-Inhalte mit unveraenderten Markern
und den Fehlerpfad (`CHANGES-Go181.md`).

Verifiziert: DNS-/SNI-/RDNS-Regressionsfilter, neuer Differentialtest separat
mit Race Detector, `go vet ./...`, Projekt-Test-Compile, statischer amd64-Build,
OpenWrt-Layout und Shell-Syntax. Ein breiter gemeinsamer Race-Lauf ueberschritt
das aeussere Zeitlimit; die vollstaendige Projektsuite und Hardwaretests
bleiben offen.

---

## Go180 – DNS-MAC-Scopes ueber gespeicherte IPv6-Identitaeten

Go180 gleicht DNS-Client-MAC-Aufloesung an `mac_of()` im ausgelieferten
`trafficchart-agg` an. DNS-Aliase und Lookups verwenden jetzt nicht nur aktuelle
Nachbareintraege (`hmac`), sondern auch gespeicherte IPv6-Adress-MACs (`amac`)
und stabile Interface-IDs (`iidmac`). Aenderungen dieser Tabellen invalidieren
die DNS-Aliase auch bei unveraendertem Map-Commitmarker. Neue BusyBox-AWK-
Regressionen pruefen beide Speicherpfade sowie `dns.map` und `dns.old`
(`CHANGES-Go180.md`).

Verifiziert: gesamter `TestDNS`-Filter, DNS-Seed-Differential 4/4, SNI/DNS-
Prioritaets-Differential 4/4, neue MAC-Gedaechtnisfaelle samt Race-Lauf,
`go vet ./...`, Projekt-Test-Compile, statischer amd64-Build, OpenWrt-Layout
und Shell-Syntax. Ein kombinierter Aggregator-Sammellauf ueberschritt das
aeussere Zeitlimit; vollstaendige Projektsuite und Hardwaretests bleiben offen.

---

## Go179 – QUIC-SNI-Fallback gegen den ausgelieferten Aggregator

Go179 erweitert die BusyBox-End-to-End-Abdeckung des SNI-Resolvers fuer
UDP/443: TCP-SNI-Paarfallback ueber verschiedene ephemere Ports, DNS-Vorrang,
globaler `rawrem`-Fallback bei Inbound-DNAT und Unterdrueckung mehrdeutiger
globaler SNI-Namen. Alle vier Differentialfaelle bestehen gegen das
unveraenderte `trafficchart-agg`. Die Go-Produktivlogik war in diesen zusaetzlichen
Faellen bereits AWK-kompatibel; diese Revision schliesst eine bisher offene
Referenztestluecke, statt einen neuen Resolverfix zu behaupten.

Verifiziert: QUIC-SNI-Differentialtest 4/4 samt Race-Lauf, Projektweiter
Test-Compile, `go vet ./...`, OpenWrt-Layout und BusyBox-Shellsyntax. Statische
Cross-Builds amd64 und arm64 wurden erstellt; der armv7-Schritt ueberschritt
das aeussere Build-Zeitlimit. Kombinierte Aggregator-Sammellaeufe und die
vollstaendige Projektsuite bleiben offen. Details: `CHANGES-Go179.md` und
`PARITY-MATRIX.md`.

---

## Go178 – Inbound-SNI-Globalfallback nach `rawrem`

Der globale SNI-IP-Fallback verwendet jetzt denselben klassifizierten Remote-
Endpunkt wie das AWK-Original (`rawrem`). Das behebt die Inbound-DNAT-Abweichung,
bei der Go die Host-Bytes teilweise unter der Peer-IP statt unter dem eindeutigen
SNI-Namen verbuchte. Der vierteilige BusyBox-Differentialtest besteht nun in
allen Faellen. Shell-sichere Testpfade verhindern zudem, dass Klammern aus
Subtestnamen den Original-Shellvergleich vorzeitig abbrechen.

Verifiziert: Inbound-SNI-Differentialtest (4/4), SNI/DNS-Seed-Differentialtest
(4/4), neun gezielte SNI-Regressionstests inklusive Race-Lauf und `go vet ./...`.
Ein breiter SNI-Sammelfilter und die vollstaendige Projektsuite sind nicht als
bestanden ausgewiesen. Details: `CHANGES-Go178.md` und `PARITY-MATRIX.md`.

---

## Go177 – TC-Topologie-Fixtures und AWK-Whitespace

Die textuellen TC-Klassen-/Filter-Fixture-Reader verwenden jetzt dieselbe
ASCII-Feldtrennung wie BusyBox-AWK (` ` und `\t`), statt Go-`strings.Fields`
mit Unicode-Whitespace. Vorangestellte Datensatz-Einrueckung wird ebenfalls
nur ASCII-basiert entfernt. Der Regressionstest prueft Space, Tab und NBSP
sowie die Abgrenzung zwischen Filter-Hook und `mirred`-Action.

Verifiziert: gezielter TC-Topologie-/Filtertest bestanden. Der breite
`internal/traffic`-Testlauf ueberschritt das aeussere Zeitlimit; keine
Gesamtsuite als bestanden ausgewiesen. Details: `CHANGES-Go177.md` und
`PARITY-MATRIX.md`.

---

## Go176 – AWK-Zahlenformat und grosse TC-/Qdisc-Summen

Go176 rundet `Sent`/`pkts` in der Shaper-JSON-Ausgabe erst nach AWK-Double-
Koerzierung mit `sprintf("%.0f")`; aeussere Interface-Rohcounter bleiben exakt.
Generische Root-, `mq`- und `cake_mq`-Drop-/ECN-/Backlog-/Overlimit-/XStat-
und CAKE-Tin-Summen bleiben bis zur JSON-Grenze als IEEE-754-Double erhalten.
Die getrennte BusyBox-`ash`-signed-64-Bit-Stufe fuer Poll-Counter bleibt
nachgebildet. Neue BusyBox-Differentialtests fuer `tc_dev_stats()` und den
vollstaendigen `trafficchart-tc`-Sample pruefen beide Darstellungen.

Verifiziert: Qdisc- und Shell/Go-Differentialtests, breite TC-/NSS-/History-/
Wi-Fi-/Reset-/Link-/RateSync-Tests samt Race-Filter, Daemon-Paket, `go vet`,
OpenWrt-Layout, Shell-Syntax und statische Builds amd64/arm64/armv7. Die
uneingeschraenkte Gesamtsuite und reale Router-Hardwaretests bleiben offen.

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

## Go174 – CAKE-MQ-Metrikgenerationen und AWK-Feldgrenzen

Go174 gleicht weitere Details von `trafficchart-common::tc_dev_stats()` ab:
CAKE-MQ-Kinddaten werden nur dann als Tin-Metrikquelle verwendet, wenn das
Original `hascake` setzt; CAKE-`sp_flows`/`bk_flows`/`max_len` bleiben von
fq_codel-`new_flows_len`/`maxpacket` getrennt. Damit bleiben Root-
`target`/`limit`-Werte erhalten, wenn ein CAKE-MQ-Kind nur einen Header, aber
keine Tin-Metrikzeilen liefert. Fehlende `dropped`-/`overlimits`-Operanden in
abgeschnittenen `Sent`-Zeilen werden wie AWK zu Null koerziert; die gesonderte
`maxpacket`-Schleifengrenze ignoriert ein letztes `ecn_mark` ohne Operand.
BusyBox-Differentialtests decken diese Faelle ab (`CHANGES-Go174.md`).

Verifiziert: kompletter Qdisc-Differentialtest, breite TC-/PPE-/NSS-/History-/
Wi-Fi-/Link-/Reset-/RateSync-Tests und Race-Lauf, Projekt-Test-Compile,
Daemon-Tests, `go vet`, OpenWrt-Layout, Shell-Syntax und statische Builds
amd64/arm64/armv7. Die uneingeschraenkte Gesamtsuite und reale Hardware-
paritaet bleiben offen; keine vollstaendige Gesamtsystem-1:1-Paritaet behauptet.

---

## Go173 – BusyBox-ash signed 64-bit TC-Summen

Go173 bildet die vorzeichenbehaftete 64-Bit-Arithmetik von BusyBox `ash` in den TC-Gesamtsummen nach. RX/TX-Bytes, Pakete, Drop-/ECN-/Backlog-Werte und die kombinierten SQM-Raten liefen in Go172 als `uint64`; bei einem Ueberlauf wich das vom Shell-Original ab. Zwei WAN-Counter mit jeweils `INT64_MAX` ergeben in `ash` beispielsweise `-2`. Negative Felder werden anschliessend vom AWK-Parser des Aggregators wegen `^[0-9]+$` als nicht verfuegbar behandelt, waehrend das JSON-Fragment den signierten `iface`-Wert behaelt. Die Health-Felder werden unabhaengig behandelt, sodass ein uebergelaufener Drop-Counter weiterhin positive ECN-/Backlog-Werte nicht verwirft.

Der End-to-End-Referenztest laeuft nun mit echtem BusyBox `ash` und BusyBox `awk` statt Host-`/bin/sh`; PATH-Stubs fuer `tc`, `ip`, `uci` und `devlink` bleiben aktiv. Neue Mehr-WAN-Faelle pruefen Byte-/Paket-Ueberlauf sowie unabhaengigen Health-Ueberlauf (`CHANGES-Go173.md`).

Verifiziert: kompletter `trafficchart-tc`-Shell/Go-Differentialtest, breiter TC-/Resolver-/History-/Wi-Fi-/Reset-/Link-/NSS-Testfilter und Race-Lauf, Projekt-Test-Compile, Daemon-Tests, `go vet`, OpenWrt-Layout, Shell-Syntax sowie statische Builds amd64/arm64/armv7. Die uneingeschraenkte `go test ./...`-Ausfuehrung ueberschritt das aeussere Zeitlimit vor Abschluss von `internal/traffic`; sie ist nicht als bestanden ausgewiesen. Reale OpenWrt-/NSS-/PPE-Hardwaretests bleiben offen.

---

## Go172 – TC-Shaper-Metadaten im BusyBox-AWK-Format

Go172 gleicht zwei sichtbare Formatierungsdetails in `trafficchart-common::tc_dev_stats()` an: Das Qdisc-Headerfeld `flows` wird wie AWK-`%d` als signed 32-bit-Integer formatiert (einschliesslich Abschneiden gebrochener Werte und des beobachteten Out-of-range-Verhaltens); konfigurierte Fallback-Raten verwenden wie AWK-`%g` sechs signifikante Stellen und dieselbe Exponentialnotation. Neue BusyBox-Differentialtests decken negative, gebrochene und ueberlaufende `flows`-Werte sowie gerundete und exponentielle Raten ab (`CHANGES-Go172.md`).

Der echte `trafficchart-tc`-Shell/Go-Vergleich enthaelt ausserdem einen gemischten Multi-WAN-Fall mit Raw-RX beim ersten WAN und IFB-Shaping beim zweiten. Er bestaetigt, dass der Root-RX-Shaper vom ersten tatsaechlich geshapten `RX_DEVS`-Device kommt. Fokussierte TC-/Resolver-/History-/Wi-Fi-/Reset-/Link-Tests und Race-Filter, projektweiter Test-Compile, Daemon-Tests, `go vet`, OpenWrt-Layout, Shell-Syntax und statische Builds amd64/arm64/armv7 bestehen. Die uneingeschraenkte Gesamtsuite und reale Hardwareparitaet bleiben offen.

## Go171 – Qdisc-Aggregate mit AWK-Double-Arithmetik

Go171 richtet die Aggregation in `trafficchart-common::tc_dev_stats()` an der
BusyBox-AWK-Zahlenarithmetik aus. Drop-, ECN-, Backlog-, Overlimit-, Flow- und
CAKE-Mark-Werte bleiben bis zur abschliessenden `sprintf("%.0f", ...)`-
Formatierung IEEE-754-Doubles. Go170 hatte qdisc-Teilwerte einzeln in `uint64`
gerundet und danach exakt addiert. Neue BusyBox-Differentialtests reproduzieren
und korrigieren die Abweichung bei `2^53 + 1` sowie bei zwei Teilwerten von
je `0.5`. Die CAKE-`marks`-Summen folgen ebenfalls der AWK-Reihenfolge.

Verifiziert: kompletter `tc_dev_stats()`-Differentialtest, unabhängige
RX-/TX-Countergeneration-Sequenz, breiter TC-/Link-/History-/Wi-Fi-/Reset-Test-
filter und fokussierter Race-Lauf, Projekt-Test-Compile, Daemon-Pakettests,
`go vet`, OpenWrt-Layout, Shell-Syntax und statische Builds amd64/arm64/armv7.
Die uneingeschraenkte Gesamtsuite und reale Routerhardware bleiben offen;
keine vollstaendige Gesamtsystem-1:1-Paritaet behauptet.

---

## Go170 – TC-Root-Paketcounter folgt der Bytecounter-Gueltigkeit

Go170 gleicht `tc_dev_stats()` exakt ab: Das AWK-Original gibt die Root-
Paketzahl nur dann aus, wenn auch die Root-Bytezahl ein reines Dezimalfeld ist.
Bei einem Qdisc-Text `Sent invalid bytes 123 pkt` muss `trafficchart-tc`
daher auf `sysfs/tx_packets` zurueckfallen. Go hatte bisher 123 direkt
uebernommen; jetzt verwendet Go wie die Shell den Sysfs-Wert. Die neue
Dezimalvalidierung bleibt getrennt von der AWK-Zahlenkoerzierung im
Shaper-JSON. Der Sample-Differentialtest wird mit `/bin/sh`, BusyBox-`awk` und
PATH-Stubs ausgefuehrt, damit ein Host-BusyBox mit eingebauten `tc`-/`ip`-
Applets den Test nicht ueberspringen laesst. Auch der `hist_reset()`-
Differentialtest bestaetigt, dass die vier unabhaengigen Drop-/ECN-Baselines
sowie Byte-/Paket-Baselines wie im AWK erhalten bleiben.

Bestanden: kompletter TC-Sample-Shell-/Go-Differentialtest, BusyBox-
`tc_dev_stats()`-Differentialtest mit dem neuen Dezimal-Grenzfall, Parser-
Regression, `hist_reset()`-Counter-Baseline-Test, breitere TC-/Link-/History-/
Wi-Fi-Regressionsgruppe und fokussierter Race-Lauf. Daemon-Pakettests,
projektweiter Test-Compile, `go vet ./...`, OpenWrt-Layout, Shell-Syntax sowie
statische Linux-Builds amd64/arm64/armv7 bestehen ebenfalls. Die uneingeschraenkte
vollstaendige Projekttestsuite und reale OpenWrt-/NSS-Hardwaretests bleiben
offen; keine vollstaendige Gesamtsystem-1:1-Paritaet behauptet
(`CHANGES-Go170.md`).

## Go169 – Qualcomm-PPE CPU-Port-Rate und Raw-RX-Fallback

Go169 portiert den in `trafficchart-common::tc_resolve()` explizit gesetzten
`TC_FALLBACK=0`-Zustand, wenn ein PPE-CPU-Port-Download-Shaper (`cpu_port_rate`)
aktiv ist und der Download-Shaper-Device-Platzhalter `dl="-"` bleibt. Go
verwendet dann weiterhin den physischen WAN-RX-Counter fuer Bytes und den
CPU-Port-Wert fuer `DownloadKbit`, markiert die Aufloesung aber nicht mehr als reinen Raw-Fallback. Dadurch bleibt der Default-WAN waehrend der
10-Sekunden-Raw-RX-Cachefrist stabil, wie im AWK-Original.

`TestPPECPUPortShaperClearsRawFallbackAndKeepsCacheLikeBusyBoxAWK` fuehrt den
Originalzweig aus der mitgelieferten BusyBox-Shell-Referenz aus und vergleicht
den Resolver bei WAN-Wechsel innerhalb und nach der TTL. Fokussierte
TC-/Resolver-/History-/Wi-Fi-/Reset-/Link-Tests, der neue Regressionstest mit
Race-Detector, Daemon-Test, projektweiter Test-Compile, `go vet`,
OpenWrt-Layout-/Shell-Pruefung sowie Linux-Builds amd64/arm64/armv7 bestehen.
Der breitere Race-Filter ueberschritt das Ausfuehrungslimit; die vollstaendige
Projekttestsuite und reale PPE-/NSS-Hardwaretests bleiben offen. Keine
vollstaendige Gesamtsystem-1:1-Paritaet behauptet (`CHANGES-Go169.md`).

## Go168 – `tc_resolve_cached()` exakt nach Shell-Cache-Regeln

Go168 korrigiert die Resolver-Cache-Invalidierung: Go167 hatte bei jedem Poll
Qdisc-, Filter-, IP-, Routen-, Klassen- und Devlink-Fingerprints geprueft und
dadurch eine neue WAN-/IFB-Aufloesung frueher als das Shell-Original ausgeloest.
Jetzt gelten die originalen Bedingungen: TTL (60 s Shaper, 10 s `RX_RAW`, 5 s
unaufgeloest), neueres Config-File, verschwundenes gecachtes Geraet oder
geaenderter WAN ausschliesslich beim Raw-Fallback. Ein Qdisc-/Redirect-Wechsel
bleibt waehrend der Cachefrist unsichtbar. Die unveraenderte
`tc_resolve_cached()`-Funktion wird im BusyBox-Differentialtest ausgefuehrt
(`CHANGES-Go168.md`).

Die fokussierten TC-/History-/Wi-Fi-/Reset-/Link-Tests, Race-Tests, BusyBox-
Cache-Differential, projektweiter Test-Compile, Daemon-Test, `go vet`,
OpenWrt-Layout-/Shell-Pruefung und Linux-Builds amd64/arm64/armv7 bestehen.
Die vollstaendige `go test -short -p 1 ./...`-Suite ueberschritt das aeussere
Zeitlimit; keine vollstaendige Gesamtsystem-1:1-Paritaet behauptet.

## Go167 – `sync_track()`-Initialisierung und Wi-Fi-Stationsgenerationen

Go167 korrigiert die adaptive Offload-Rate-Erkennung: Nach einem partiellen
oder fehlenden TC-Paar setzt `sync_track()` im AWK-Original `gd_init` zurueck;
der erste anschliessende vollstaendige Poll ist nur eine neue Baseline und darf
noch keinen stale-run starten. Go bildet diesen Zustand jetzt explizit ab,
auch nach `hist_reset()`. Ein extrahierter BusyBox-AWK-Differentialtest prueft
Start, RX-only-Poll, Reinitialisierung, naechsten vollstaendigen Poll und
History-Reset. Ein weiterer Mehr-Poll-Test vergleicht Wi-Fi-Station-Abgang,
gueltig leeren Sample, fehlgeschlagenen Dump, Rejoin, Counter-Reset und
`hist_reset()` gegen die unveraenderte `wifi_pass()`-Funktion
(`CHANGES-Go167.md`).

Die fokussierte TC-/History-/Wi-Fi-/Reset-/Link-Testgruppe und derselbe Race-
Filter, `go vet`, Daemon-Pakettests und OpenWrt-Layout-/Shell-Pruefungen
bestehen. Die vollstaendige Paket-Test-/Race-Suite sowie reale
OpenWrt-/NSS-/Wi-Fi-Hardwareparitaet bleiben offen; keine vollstaendige
Gesamtsystem-1:1-Paritaet behauptet.

## Go166 – TC-/SQM-Counter im AWK-Double-Format

Go166 portiert `tc_update()`-Arithmetik fuer Byte-, Paket-, Drop-, ECN- und
Backlog-Counter: Counter werden vor dem Subtrahieren und Akkumulieren wie AWK
in `float64` konvertiert. TC-Gesamtwerte und der Rate-Ring bleiben Doubles;
History-Shaper-Werte folgen den globalen `shd_*`/`she_*`-Totals und den
separaten `ssh_*`-Baselines fuer 5m/1h/1d; erst beim JSON-Commit wird mit
`%.0f` gerundet. Link-Unaccounted und Kalibrierung ziehen jetzt wie
`un_update()`/`cal_update()` gespeicherte Snapshots von globalen TC-/CT-
Double-Totals ab, statt pro Poll Deltas lokal zu summieren. Das JSON-Schema
bleibt unveraendert. BusyBox-Differentialtests um 2^53 decken TC-Delta, Rate,
Paketcounter, globale Link-Baselines, Drop/ECN/Backlog und History-Roundtrip ab
(`CHANGES-Go166.md`). Die breite
TC-/History-/Wi-Fi-/Reset-/Link-Baseline-Testgruppe, fokussierte Race-Tests, `go vet`,
Daemon-Test, OpenWrt-Layout, Shell-Syntax und Linux-Cross-Builds fuer
amd64/arm64/armv7 bestehen. Die vollstaendige Paketsuite ueberschritt das
Zeitlimit; Gesamtsystem-1:1-Paritaet ist nicht nachgewiesen.

## Go165 – BusyBox-AWK-Zahlenarithmetik fuer TC und Wi-Fi

Go165 gleicht `%.0f`-Half-even-Rundung bei `un_rx_bytes`/`un_tx_bytes` und die
zweistufige Zahlenarithmetik von `trafficchart-wifi` ab. Stationszeilen werden
vor dem MAC-Merge wie im ersten AWK-Durchlauf gerundet; danach summiert Go die
bereits formatierten Zeilen als Double. Kumulative Wi-Fi-Device-/History-
Zaehler verwenden ebenfalls AWK-kompatible Double-/Half-even-Buchung.
BusyBox-Differentialtests reproduzieren Werte um 2^53 und den Produktionspfad
von `linkAccounting.output()` (`CHANGES-Go165.md`). Fokussierte TC-/Wi-Fi-/
Reset-Tests, Race-Regressionen, `go vet`, Daemon-Tests und Layoutpruefungen
bestehen. Vollstaendige Suite und Gesamtsystem-1:1-Paritaet sind nicht
nachgewiesen.

## Go164 – Reset-Zustand von Live-Flows, WLAN und TC-Linkzaehlern

Go164 gleicht `hist_reset()` beim unmittelbaren Reset-Snapshot ab: Device-
Display-Caches werden geloescht, Host-Inventar und Wi-Fi-Baselines bleiben;
`top_flows` behaelt die laufenden `fact[]`-Eintraege und faellt bis zum
naechsten Flow-Pass auf Device-Key/keine IP zurueck. Der TC-Linkpfad behaelt
`un_cum_*`, Konfidenz, `tcpk_ok`, `dtp` und die qdisc-Baselines bis zum
jeweiligen AWK-Zeitpunkt; erst das erste vollstaendige TC-Update setzt die
Unaccounted-Bytezaehler auf null. BusyBox-AWK-Reset-Differentialtests und die
fokussierten TC-/Wi-Fi-/Reset-Gruppen bestehen (`CHANGES-Go164.md`). Der
breitere kombinierte Race-Lauf ueberschritt das Zeitlimit; die vollstaendige
Testsuite und funktionale 1:1-Paritaet sind nicht nachgewiesen.

## Go163 – `ATTR_*`-Attribution und Original-Resolver-Scope

Go163 korrigiert die verspätete Proxy-Attribution: `attr_match()` verschiebt
nur die Geräte→App-Tooltip-Beziehung. Host→Gerät-Top, Host-/History-Zuordnung
und App→Destination bleiben am ursprünglichen Router-WAN-Flow. Der erkannte
LAN-Client darf dessen DNS-Scope nicht rückwirkend ändern (Download und
Upload); `DNS_ANY_CLIENT` bleibt die einzige globale Fallback-Regel und
respektiert Mehrdeutigkeiten.
Sieben `ATTR_*`- und drei DNS-Scope-Sequenzen bestehen end-to-end gegen das
unveränderte BusyBox-AWK (`CHANGES-Go163.md`). Die vollständige Test-Suite ist
nicht abgeschlossen; vollständige funktionale 1:1-Parität ist nicht belegt.

## Go162 – gecachtes `epoch_now` fuer DNS, SNI und RDNS

Go162 verwendet im Poll denselben aus der gecachten `wall_refresh()`-Uhr
berechneten `epoch_now` wie das AWK-Original. Der Wert fliesst in die DNS-,
SNI- und RDNS-Map-Reader sowie in die DNS-/SNI-Flow-Aufloesung ein. Ein
ungueltiger Wall-Clock-Zustand bedeutet `epoch_now == 0`, sodass Eintraege
nicht anhand einer unplausiblen Systemuhr verfrueht ablaufen. Vollstaendige
Details, Regressionen und Testgrenzen: `CHANGES-Go162.md`.

Go161 ergaenzt die zugrunde liegende History-Wanduhr mit 60-s-/15-s-Refresh,
`epoch >= last_t`-Gate, Future-Pruning und originaler Startup-/Shutdown-
Reihenfolge (`CHANGES-Go161.md`). Go160 korrigiert den `vflow`-Geraete-
Lifecycle bei Nulldelta (`CHANGES-Go160.md`).

Verifiziert sind die genannten fokussierten Regressionen, Race-Tests,
BusyBox-Differentialtests, `go vet`, Layout-/Shell-Pruefungen und statische
amd64-/arm64-Builds. Der kombinierte grosse `internal/traffic`-Testfilter
ueberschritt das aeussere Ausfuehrungslimit; die vollstaendige Paketsuite ist
nicht als bestanden ausgewiesen. Keine vollstaendige funktionale 1:1-Paritaet
belegt; externe Referenzfolgen und reale OpenWrt-/Qualcomm-NSS-Hardwaretests
bleiben offen.
---

## Go160 – Proxy-vflow erzeugt kein Gerät bei Nulldelta

Go160 verschiebt `deviceIdentity()` aus der vorgezogenen
`classifyProxyService()`-Klassifizierung in den AWK-kompatiblen
`d1 > 0 || d2 > 0`-Zweig. Der Warm-up-Poll, Idle-Polls und reine Paket-Deltas
registrieren deshalb kein Proxy-Gerät. Auch der Proxy-FASTPATH-Hit legt keine
leere Gerätezeile mehr an. Transparente REDIRECT-Flows mit ausgeschlossenen
Listener-Ports bleiben normale LAN→WAN-Flows. Der mehrpolige BusyBox-
Differentialtest und FASTPATH-an/aus-Regressionen bestehen (`CHANGES-Go160.md`).
Keine vollständige funktionale 1:1-Parität belegt.

---

## Go159 – Seed-Differential fuer DNS, SNI, rdns und IPv6-Sonderfaelle

Go159 vergleicht Hostnamen-Aufloesung (DNS, `dns.old`, SNI, rdns) sowie
IID-Mehrdeutigkeit und IPv4-mapped IPv6 end-to-end mit dem ausgelieferten
`trafficchart-agg` (`CHANGES-Go159.md`). Keine Abweichung gefunden, nur
Regressionsschutz. Keine vollstaendige 1:1-Paritaet belegt.

---

## Go158 – IPv6-Seed-Differential

Go158 vergleicht den Go-Aggregator auch auf IPv6-Folgen mit dem ausgelieferten
`trafficchart-agg` (siehe `CHANGES-Go158.md`) und behebt die gefundene
`inb_noreply`-Abweichung. Keine vollstaendige 1:1-Paritaet belegt.

---

## Go157 – Aggregator-Seed-Differential gegen `trafficchart-agg`

Go157 vergleicht den unveraenderten `trafficchart-agg` unter BusyBox mit dem
Go-Aggregator auf seed-generierten Conntrack-Folgen (siehe `CHANGES-Go157.md`) und
korrigiert die dabei gefundenen Abweichungen: Tooltip-Tupelformat, `resolve_only`
(keine App-/Host-Zeilen und kein Pending fuer Flows ohne Delta) und die Praesenz
von `top`. Nicht abgedeckt: IPv6, DNS/SNI/RDNS, TC, History, wanduhrabhaengiges
Verhalten. Keine vollstaendige 1:1-Paritaet.

---

## Go156 – Netify-Flow-Socket-Auswahl wie `trafficchart-apps`

Go156 bildet `netifyd -V`, `select_flow_socket()` und `discover_v5_sink_socket()`
des Originals nach (siehe `CHANGES-Go156.md`). Die Go155-Entscheidung allein
anhand der Sink-Config entfaellt, ebenso die Go-eigene Variable
`NETIFY_SOCKET`. Differentialtests laufen gegen die ausgelieferten Shell-
Funktionen unter BusyBox. Das History-`wall_refresh()`-Gating wurde in Go161 portiert; Go162 ergaenzt
den gemeinsamen gecachten `epoch_now` fuer DNS-/SNI-/RDNS-Ablauf. Externe
Aggregator-Seeds und NSS-Hardwaretests bleiben offen. Keine vollstaendige
1:1-Paritaet.

---

## Go155 – IPv4-mapped IPv6 folgt auch bei LAN-/Router- und Host-Identitaet dem Original

Go155 korrigiert die IPv4-mapped-IPv6-Klassifizierung gegen die unveraenderten
BusyBox-AWK-Funktionen `islocal_raw()`, `nonhost()` und `dev_key()`. Gemappte
Adressen werden bei diesen Regeln als vollstaendige IPv6-Werte behandelt, nicht
als ihre eingebettete IPv4-Adresse. `hmac`, `amac` und `rtr` bleiben exakte,
familienqualifizierte Schluessel. Hostinventar, Router-Snapshot, MAC-Aufloesung,
unresolved-v6 und Device-Reconciliation verwenden denselben voll expandierten
IPv6-Key wie die Conntrack-Referenz. Auch unbekannte IPv6-Device-Keys folgen
wieder der voll expandierten `%pI6`-Schreibweise.

Die Differentialtests vergleichen die extrahierten Original-AWK-Funktionen
byte-/wertgenau mit Go und pruefen mapped loopback, link-local, multicast,
RFC1918, unspecified, Host-/Router-Keytrennung sowie native und gemappte
unaufgeloeste IPv6-Device-Keys. Die Go154 DNS-/Netlink-/Netify-/RDNS-/SNI- und
Skip-Diagnostik-Korrekturen bleiben enthalten.

Verifiziert: `go test -p 1 ./... -count=1 -timeout=40s`, vollstaendige
`internal/traffic`-Testsuite, fokussierte mapped-IPv6-Differentialtests und
Race-Tests, `go vet ./...`, gofmt, `make verify-layout` und BusyBox-`ash -n`.
Das Go155-Release enthaelt ausschliesslich Quellcode, Tests, Originalskripte und
Dokumentation – keine Binaries, Cross-Builds oder Build-Verzeichnisse.

Die vollstaendige funktionale 1:1-Paritaet ist weiterhin nicht abgenommen.
Vollstaendige externe Aggregator-Referenz-Seeds und reale
OpenWrt-/Qualcomm-NSS-Hardwaretests bleiben offen.

---

## Go153 – SVCB-/HTTPS-Hints folgen dem Legacy-AWK-Parser

`trafficchart-dns:handle_resp()` verarbeitet SVCB-/HTTPS-Parameter aus der
von tcpdump ausgegebenen Textdarstellung. Der Originalparser verlangt weder
eine aufsteigende SvcParam-Key-Reihenfolge noch unterdrueckt er IPv4-/IPv6-Hints,
wenn ein HTTPS-/SVCB-Record im AliasMode zugleich Hint-Parameter enthaelt.
Go153 bildet diese beobachtete Legacy-Semantik nach: Hint-Parameter werden in
Wire-/Textreihenfolge verarbeitet, wiederholte Hint-Keys bleiben erhalten,
AliasMode-Beziehungen werden angelegt und ihre Hint-Adressen werden ebenfalls
uebernommen. Bei einem Root-Alias-Ziel `.` wird kein Alias angelegt, vorhandene
Hints werden aber weiterhin gelernt.

`TestDNSSVCBHintOrderingAndAliasModeMatchShippedAWK` vergleicht drei
End-to-End-Faelle bytegenau mit dem unveraenderten `trafficchart-dns` unter
BusyBox-AWK. `TestDecodeDNSHTTPSLegacyAcceptsRepeatedHintKeysAndAliasModeHints`
prueft wiederholte Hint-Keys und AliasMode mit Hints. Die Wire-Tests behalten
strikte RDLENGTH- und Hint-Laengenpruefungen bei. Diese Tests dokumentieren
einen Legacy-Kompatibilitaetsvertrag, keine RFC-9460-Konformitaet der bewusst
nicht-kanonischen Testnachrichten.

Verifiziert: `go test -p 1 ./... -count=1 -timeout=90s`, DNS-/Wire-/Native-DNS-
Testgruppe, fokussierter Race-Lauf, `go vet ./...`, gofmt, `make verify-layout`
und BusyBox-Shellsyntax. Ein nicht-serieller Gesamtlauf ohne `-p 1` erreichte
das aeussere Zeitlimit; der serielle Gesamtlauf bestand. Keine Binaries oder
Cross-Build-Verzeichnisse wurden erzeugt oder dem Archiv beigefuegt.

Go153 schliesst diese konkrete SVCB-/HTTPS-Abweichung, nicht die vollstaendige
funktionale 1:1-Paritaet. Reale OpenWrt-/Qualcomm-NSS-Hardwaretests und
vollstaendige externe Aggregator-Referenz-Seeds bleiben offen.

---

## Go152 – DNS-QCLASS-/RRCLASS-Verhalten an tcpdump/AWK angeglichen

Das unveränderte `trafficchart-dns` verarbeitet DNS-Antworten anhand der
Textdarstellung von tcpdump. Bei Resource Records mit einer Klasse ungleich
`IN` erkennt `rr_owner()` das vor dem RR-Typ stehende Klassenkürzel (z. B.
`CH`) als Owner. `rrttl()` fällt dabei auf 60 Sekunden zurück. Go hatte solche
Records bisher komplett verworfen.

Go152 bildet diese beobachtete Legacy-Semantik nach: Nicht-IN-Klassenkürzel
werden als kleingeschriebener Owner (`ch`, `hs`, `cs`, `none`, `any` bzw.
`class<number>`) verwendet; die Wire-TTL wird durch den 60-Sekunden-Fallback
ersetzt. QCLASS der Frage bleibt – wie im Shell-Original – unberücksichtigt.

`TestDNSNonINClassOwnerAndTTLFallbackMatchShippedAWK` prüft bytegenau gegen
das originale `trafficchart-dns` unter BusyBox-AWK die QCLASS-unabhängige
Korrelation, die Zuordnung im CHAOS-Fall und den Negativfall mit abweichendem
Query-Namen. `TestDNSLegacyClassTokenMatchesTcpdumpClassMnemonics` deckt die
bekannten Klassenkürzel und den numerischen Fallback ab. Der Differentialtest
war vor dem Fix rot und ist jetzt grün.

Verifiziert: vollständige Go-Testsuite, DNS-Testgruppe, fokussierter Race-Test
des geänderten Pfads, `go vet`, gofmt, OpenWrt-Layout und Shell-Syntax. Der
gesamte DNS-Race-Lauf überschritt das äußere Zeitlimit und wird nicht als PASS
gewertet. Keine Cross-Builds oder Binaries wurden erzeugt oder angehängt.

Go152 schließt diese konkrete QCLASS-/RRCLASS-Textparserabweichung, nicht die
vollständige funktionale 1:1-Parität. Reale OpenWrt-/Qualcomm-NSS-Hardwaretests
und vollständige externe Aggregator-Referenz-Seeds bleiben offen.

---

## Go151 – DNS-Zählergrenzen folgen der tatsächlichen Wire-Länge

Go verwirft nicht mehr jede DNS-Nachricht mit mehr als 64 Fragen oder mehr als
4.096 Resource Records. Das Original kennt diese willkürlichen Grenzen nicht.
Der Parser prüft die minimal erforderliche Wire-Länge (5 Bytes je Question,
11 Bytes je RR) und verarbeitet danach alle strukturell möglichen Einträge.

`TestDNSMultiQuestionCountBeyondLegacy64LimitMatchesShippedAWK` prüft 65
nicht unterstützte TXT-Fragen vor einer unterstützten A-Frage bytegenau gegen
das unveränderte `trafficchart-dns` unter BusyBox-AWK. Ein zweiter Test nimmt
4.097 strukturell gültige Resource Records an.

Verifiziert: `go test ./... -count=1`, DNS-Testgruppe mit und ohne `-race`,
`go vet ./...`, gofmt, `make verify-layout` und BusyBox-Shell-Syntaxprüfung.
Für Go151 wurden keine Cross-Builds erzeugt. Das Go151-Archiv ist ein
Quellcodepaket ohne kompilierte Binaries.

Go151 schließt diese konkrete DNS-Zählerabweichung, nicht die vollständige
funktionale 1:1-Parität. Reale OpenWrt-/Qualcomm-NSS-Hardwaretests und
vollständige externe Aggregator-Referenz-Seeds bleiben offen.

---

## Go150 – Multi-Question-DNS wählt erste unterstützte Frage wie AWK

`trafficchart-dns:handle_req()` scannt die gesamte tcpdump-Fragezeile und
nimmt das erste unterstützte Question-Token (`A?`, `AAAA?`, `HTTPS?`, `SVCB?`).
Go hatte nur den ersten DNS-Wire-Question-Eintrag ausgewertet. Wenn dieser
beispielsweise `TXT` war und danach eine unterstützte `A`-Frage folgte, wurde
kein Pending-Eintrag angelegt. Go150 durchläuft jetzt die gesamte
Question-Sektion und wählt den ersten unterstützten Typ in Eingabereihenfolge.

`TestDNSMultiQuestionSelectsFirstSupportedQuestionLikeShippedAWK` bildet
`TXT ignored.example`, `A wanted.example` und danach `AAAA later.example` als
Wire-Paket ab. Der unveränderte `trafficchart-dns`-Shellpfad wählt dabei
`wanted.example` als erste unterstützte Frage; Go wird bytegenau mit dessen
`dns.map`-Datensatz verglichen. Der Test war
vor dem Fix rot (Go ohne Mapping, AWK mit `wanted.example`) und ist danach grün.

Verifiziert: vollständige serielle Go-Testsuite, DNS-/DNS-Wire-/Native-DNS- und
Capture-Testgruppe einschließlich Race-Instrumentierung, `go vet`, gofmt,
OpenWrt-Layout, Init-Shell-Syntax und statische CGO-freie Builds für amd64,
arm64, armv7 und mipsle/softfloat. Details und Grenzen stehen in
`CHANGES-Go150.md`, `PARITY-MATRIX.md`.

Go150 schließt diese konkrete Multi-Question-Abweichung, nicht die vollständige
funktionale 1:1-Parität. Reale OpenWrt-/Qualcomm-NSS-Hardwaretests und
vollständige externe Aggregator-Referenz-Seeds bleiben offen.

---

## Go149 – DNS-Reverse-CNAME-Propagation in AWK-Listenreihenfolge

Das Original `trafficchart-dns` speichert Reverse-CNAME-Eltern in einer
geordneten AWK-Liste und propagiert diese in Einfügereihenfolge. Go148 nutzte
hierfür eine Go-Map mit nicht stabiler Iterationsreihenfolge. Go149 verwendet
jetzt eine geordnete, auf 16 Eltern begrenzte Liste; Ersetzen und Löschen
behalten die Reihenfolge der übrigen Eltern bei.

`TestDNSReverseAliasPropagationOrderMatchesShippedBusyBoxAWK` erzeugt drei
CNAME-Eltern, deren resultierende `dns.map`-Schlüssel gezielt im selben
BusyBox-Hash-Bucket liegen. Der Test vergleicht den vollständigen Flush
bytegenau mit dem unveränderten `trafficchart-dns` unter BusyBox-AWK. Eine
Negativkontrolle mit umgekehrter Propagationsreihenfolge schlägt nachweislich
fehl. Die bestehende 16-Eltern-Grenze und Ersetzen/Löschen bleiben zusätzlich
testabgedeckt.

Verifiziert: vollständige serielle Go-Testsuite, fokussierte DNS-/DNS-Wire-/
Native-DNS-Testgruppe, DNS-/Capture-Race-Gruppe, `go vet`, gofmt,
OpenWrt-Layout, Init-Shell-Syntax und statische CGO-freie Linux-Cross-Builds
für amd64, arm64, armv7 und mipsle/softfloat. Details und Verifikationsgrenzen
stehen in `CHANGES-Go149.md`, `PARITY-MATRIX.md`.

Go149 schließt diese konkrete Reihenfolgeabweichung, nicht die vollständige
funktionale 1:1-Parität. Reale OpenWrt-/Qualcomm-NSS-Hardwaretests und
vollständige externe Aggregator-Referenz-Seeds bleiben offen.

---

## Go148 – DNS-CNAME-Fallback bei Antworten ohne beobachtete Anfrage

`trafficchart-dns` kann einen DNS-Antwortdatensatz auch ohne passenden
Query-Eintrag zuordnen, wenn er einen gültigen CNAME-/SVCB-Alias enthält. Das
Original-AWK verwendet dann den letzten Alias-Zielnamen `cn` als Host-Fallback
und verarbeitet die Antwort ohne gespeicherten Query-Typ. Go hatte solche
Antworten bislang vollständig verworfen. Go148 bildet jetzt den Fallback,
die Owner-Relevanz und den leeren `qtype` nach.

`TestDNSUnmatchedCNAMEResponseFallbackMatchesShippedBusyBoxAWK` führt das
unveränderte `trafficchart-dns` unter BusyBox-AWK aus und vergleicht den
`dns.map`-Datensatz bytegenau. Es deckt A- und unbekannte Question-Typen ohne
Pending-Eintrag sowie den Negativfall ohne CNAME ab.

Verifiziert: fokussierte DNS-/DNS-Wire-/Native-DNS-Testgruppe, Race-Test des
geänderten Differentialpfads, `go vet`, gofmt, OpenWrt-Layout, Init-Shell-
Syntax und statische CGO-freie Linux-Cross-Builds für amd64, arm64, armv7 und
mipsle/softfloat. Der vollständige Gesamttestlauf und die breitere DNS-Race-
Gruppe überschritten das äußere Zeitlimit und werden nicht als bestanden
behauptet. Details stehen in `CHANGES-Go148.md`, `PARITY-MATRIX.md` und
`PARITY-MATRIX.md`.

Go148 schließt diese konkrete DNS-Abweichung, nicht die vollständige
funktionale 1:1-Parität. Reale OpenWrt-/Qualcomm-NSS-Hardwaretests und
vollständige externe Aggregator-Referenz-Seeds bleiben offen.

---

## Go147 – SNI-TCP-Sequenzarithmetik an das Original angeglichen

Der SNI-Reassembler verwendet jetzt dieselbe nicht modulo-2^32 arbeitende
Sequenzarithmetik wie `trafficchart-sni`: Das Original-AWK berechnet
`stream_next = seq + payload length` als Zahl; Go addierte bisher in `uint32`
und konnte bei einem Sequenzueberlauf einen ClientHello zusaetzlich
vervollstaendigen. Ein BusyBox-Differentialtest mit einem Segment ab
`0xfffffff0` und dem Folgesegment ab `8` reproduziert den Unterschied. Go
haelt die Sequenzgrenze jetzt als `uint64` und verwirft den Folgesegment-Pfad
wie das Original.

Verifiziert: vollstaendige serielle Go-Testsuite, fokussierter SNI-/Aggregator-
SNI-Race-Lauf, `go vet`, gofmt, OpenWrt-Layout, Init-Shell-Syntax sowie statische
CGO-freie Linux-Cross-Builds fuer amd64, arm64, armv7 und mipsle/softfloat.
Details und Grenzen stehen in `CHANGES-Go147.md`, `PARITY-MATRIX.md` und
`PARITY-MATRIX.md`.

Go147 schliesst diese konkrete Randfallabweichung, nicht die vollstaendige
funktionale 1:1-Paritaet des Gesamtsystems. Reale OpenWrt-/Qualcomm-NSS-
Hardwaretests und vollstaendige externe Aggregator-Referenz-Seeds bleiben offen.

---

## Go146 – SNI-Map-Reader bildet AWK-SUBSEP-Schlüssel nach

Go146 schließt eine Randfallabweichung beim Einlesen der SNI-Capture-Map:
Das Original bildet mehrteilige AWK-Array-Indizes mit `SUBSEP`. Zwei
unterschiedliche, syntaktisch akzeptierte Text-Tupel können deshalb denselben
Schlüssel bilden. Go entfernt bei einem solchen Konflikt nun den vorherigen
Struct-Key und behält wie das Original den letzten Datensatz; `mapCount` zählt
weiterhin jede akzeptierte Zeile. Der Flush schreibt die Rohfelder des letzten
Datensatzes.

`TestSNIReaderMapReloadValidationMatchesOriginalBusyBoxAWK` vergleicht den
kompletten Reader mit dem ausgelieferten BusyBox-AWK. Vor dem Fix: 15 Go-Einträge
gegenüber 14 AWK-Einträgen; nach dem Fix stimmen die Maps überein.
`TestSNIReaderSubsepCollisionUsesLastAWKRowAndPreservesFlushFields` prüft
zusätzlich Last-Row-Wins, die unveränderte BusyBox-Hash-Reihenfolge und den
Flush bytegenau. Details und Verifikationsgrenzen stehen in
`CHANGES-Go146.md`, `PARITY-MATRIX.md`.

Verifiziert: vollständige Go-Testsuite, `go vet`, `gofmt`, OpenWrt-Layout,
Init-Shell-Syntax, fokussierte SNI-/Aggregator-SNI-Race-Tests und statische
CGO-freie Linux-Cross-Builds für amd64, arm64, armv7 und mipsle/softfloat.

Go146 ist keine vollständige 1:1-Abnahme des Gesamtsystems. Reale
OpenWrt-/Qualcomm-NSS-Hardwaretests, vollständige externe Aggregator-Referenz-
Seeds und vollständige Kernel-/Qdisc-Matrizen bleiben offen.

---

## Go145 – TC-Resolver-Cache und konfigurierte WAN-Priorität

Go145 schließt eine Cache-Paritätslücke im TC-Resolver: Bei einem
Raw-Counter-Fallback prüft Go jetzt wie `tc_resolve_cached()` im Original erneut
die vollständige `tc_detect_wan_dev()`-Prioritätskette. Damit wird eine erst
nachträglich aktive konfigurierte logische `wan_dev`-Schnittstelle erkannt,
auch wenn die alte Default-Route und das alte WAN-Interface weiter bestehen.

`TestTCFallbackCacheRechecksConfiguredLogicalWANBeforeDefaultRoute` prüft den
Laufzeitwechsel von `uplink` auf `eth1`; beide Zustände werden zusätzlich mit
dem ausgelieferten `tc_detect_wan_dev()` unter BusyBox verglichen. Details und
Verifikationsgrenzen stehen in `CHANGES-Go145.md`, `PARITY-MATRIX.md` und
`PARITY-MATRIX.md`.

Verifiziert: Go 1.23.2, BusyBox v1.37.0; vollständige Testsuite, `go vet`,
`gofmt`, OpenWrt-Layout, Init-Shell-Syntax und fokussierter Race-Lauf PASS.
Statische CGO-freie Linux-Cross-Builds amd64, arm64, armv7 und mipsle/softfloat
wurden einzeln erfolgreich ausgeführt.

Go145 ist keine vollständige 1:1-Abnahme des Gesamtsystems. Reale
OpenWrt-/Qualcomm-NSS-Hardwaretests, vollständige externe Aggregator-Referenz-
Seeds und vollständige Kernel-/Qdisc-Matrizen bleiben offen.

---

## Go144 – OpenWrt-Startup- und Shell-Parität

Go144 schließt die vier im vorherigen Go143-Arbeitsstand markierten
Startup-Abweichungen: exakte `get_bool()`-Case-/Whitespace-Semantik,
UCI-Abschnittsauswahl nach dem Namen `global` unabhängig vom Typ, die vollständige
Shell-Zeichenklassenregel für Netify-`.sock`-Pfade sowie `rm -f`-Verhalten und
die DNS-abhängige Anlage des Runtime-Verzeichnisses.

Die Regressionstests vergleichen `get_bool()`, die Netify-Socket-Auswahl und
`rm -f` direkt mit BusyBox `sh` bzw. `rm`. Weitere Tests decken die UCI-
Abschnittsauswahl und die Startup-Verzeichniszustände ab. Details stehen in
`CHANGES-Go144.md` und `PARITY-MATRIX.md`.

Verifiziert: Go 1.23.2, BusyBox v1.37.0; vollständige Testsuite,
`go vet`, `gofmt`, OpenWrt-Layout und Init-Shell-Syntax PASS. Statische,
CGO-freie Linux-Cross-Builds amd64, arm64, armv7 und mipsle/softfloat wurden
einzeln erfolgreich ausgeführt. Die kombinierte `make cross`-Ausführung wurde
beim ARM64-Schritt durch das Ausführungslimit beendet; der Einzelbuild war
anschließend erfolgreich.

Go144 ist keine vollständige 1:1-Abnahme des Gesamtsystems. Reale
OpenWrt-/Qualcomm-NSS-Hardwaretests und vollständige externe Aggregator-
Referenz-Seeds sind weiterhin offen.

---

## Go143 – `/proc/uptime`-Feld- und AWK-Zahlenkoerzierung

Der Aggregator liest die Laufzeit im Original in `trafficchart-agg:uptime()` mit
`split(l, a, " ")` und `a[1] + 0`. Der Go-Pfad verwendete bisher
`strings.Fields` plus `strconv.ParseFloat`. Das war bei Unicode-Whitespace
nicht semantisch identisch: Go konnte einen Unicode-Whitespace-Praefix
entfernen und dadurch einen spaeteren Zahlenwert als Uptime akzeptieren,
waehrend BusyBox-AWK das erste Feld byteorientiert behandelt und dessen
AWK-Zahlenkoerzierung anwendet.

Aenderung:
- `ReadUptime()` delegiert an `parseProcUptimeSeconds()`.
- Die Feldwahl nutzt `awkFirstField()`; die anschliessende `+ 0`-Semantik
  nutzt den vorhandenen BusyBox-AWK-Zahlenkonverter `busyBoxAWKNumericValue()`.
- `TestParseProcUptimeSecondsMatchesShippedBusyBoxAWK` vergleicht zehn normale
  und adversariale Eingaben direkt mit dem ausgelieferten BusyBox-AWK, darunter
  Space, Tab, NBSP, nichtnumerische Tokens, Hex-/Exponentwerte und leere Zeilen.

Verifiziert in dieser Umgebung: Go 1.23.2, BusyBox v1.37.0;
`go test -p 1 ./... -count=1 -timeout=180s` PASS; `go vet ./...` PASS;
`gofmt` sauber; statische CGO-freie Linux-Cross-Builds amd64, arm64 und
armv7 PASS. mipsle/softfloat und Hardwarevalidierung sind fuer diesen Schritt
noch nicht erneut abgeschlossen.

Go143 ist ein eng begrenzter weiterer Paritaetsschritt, keine Gesamtabnahme.

---

## Go142 – tc_ifb_of / tc_find_ifb wortgetreu, rpcd-Testregex korrigiert

Pruefung von Go141 (Go 1.22.2, BusyBox v1.37.0.git gegen musl) und Korrekturen:

- `tc.go` `findRedirect()`: Original `tc_ifb_of()` wertet jedes `device <name>`-Paar
  case-sensitiv aus, entfernt aus dem Namen alle Zeichen ausserhalb
  `[A-Za-z0-9._@-]` (`ifbA,extra` -> `ifbAextra`), merkt jeden nichtleeren Namen
  einmal und nimmt den ersten mit konfigurierter Rate. Go nutzte eine
  `(?i)`-Regex mit Abschneiden am ersten ungueltigen Zeichen. Jetzt
  `awkFields()` + `tcStripDevName()`; die tote Regex `tcRedirectRE` ist entfernt.
- `rpcd_test.go`: Die Referenz-Shell enthielt `/^{/`, das Original
  (`luci.trafficchart`) `/^\{/`. Mit musl/glibc-`regcomp` ist `/^{/` ein
  Regexfehler; der Test lief nur mit toleranter Regex-Bibliothek.
- Neu `tc_ifb_of_parity_test.go`: `TestFindRedirectMatchesShippedTCIfbOf`
  (10 Filtertexte gegen das echte `tc_ifb_of`) und
  `TestFindFallbackIFBMatchesShippedTCFindIfb` (9 Faelle gegen `tc_find_ifb`).
  Negativkontrolle: mit altem `findRedirect` 2 FAIL (Gross-/Kleinschreibung,
  Namensbereinigung).

Behoben im Test: `TestAWKNumericMatchesInstalledAWK/-NaN` haengt von der
libc ab; der Test vergleicht jetzt nur noch NaN-Eigenschaft, nicht das Vorzeichen.
Produktivcode unveraendert. Mit glibc behaelt `strtod("-NaN")` das Vorzeichen (`-nan`), mit musl
(OpenWrt) nicht (`nan`). `awkNumeric()` und `awkPrintfF0()` modellieren glibc.

Verifiziert: `go build`, `go vet`, `gofmt -l` sauber; `go test -p 1 ./...` PASS
komplett; Cross-Builds siehe PARITY-MATRIX.md.
Nicht behauptet: Gesamtparitaet, Hardwarevalidierung.

---

## Go141 – TC-Qdisc-Differentialmatrix erweitert; CAKE-ECN-Addition korrigiert

Dieser Schritt setzt auf Go140 auf und erweitert den Vergleich des nativen
TC-Parsers gegen `tc_dev_stats()` aus dem ausgelieferten
`trafficchart-common`.

- **CAKE-/fq_codel-ECN-Kombination:** Das Original-AWK addiert `marks` mit
  `se[q] += marks_total`. Wenn auf demselben Qdisc zuvor `ecn_mark` aus
  `maxpacket`-xstats gelesen wurde, muss die CAKE-Marks-Zeile diesen Wert
  erweitern. Go hatte den Wert zuvor ersetzt. `parseTCQdiscs()` initialisiert
  nun die Marks-Summe mit dem vorhandenen ECN-Zähler und addiert anschliessend
  die Werte der Marks-Zeile. Der Unterschied war durch neue generierte
  Differentialfälle reproduziert worden (Original 206, Go vorher 6).
- **Erweiterte `tc_dev_stats()`-Matrix:** 48 reproduzierbare Root-Qdisc- /
  Backend- / Konfigurationsraten-Kombinationen decken `fq_codel`, `cake`,
  `tbf`, `htb`, `pfifo_fast`, `noqueue`, Generic/NSS und Config-Raten 0/999/
  1000/1500 kbit/s ab. Hinzu kommen MQ-/CAKE-MQ- und gemischte Queue-Faelle,
  acht NSS-Varianten sowie die bisherigen Regression-Fixtures. Jede Fixture
  wird durch das Original-Shell-Wrapper-Skript mit BusyBox-AWK ausgewertet
  und gegen `parseTCQdiscs()`/`shapeDetails()` verglichen.
- **`Sample()`-End-to-End:** Vier weitere Fixtures vergleichen beide
  Original-Ausgabezeilen mit Go: zwei Generic-WANs mit getrennten IFBs,
  `cake_mq` mit Cake-Child-Qdiscs sowie `noqueue`-Sysfs-Fallback ohne und mit
  Ingress-Redirect. Der `tc`-Stub filtert Qdisc- und Filter-Ausgaben jetzt
  nach dem jeweils angefragten Device, damit Mehrgeräte-Fälle den
  Original-Aufrufvertrag abbilden.

Differentialtests:
- `TestTCDevStatsMatchesShippedAWK`
- `TestTCSampleMatchesShippedTrafficchartTC`

Verifiziert in dieser Entwicklungsumgebung: Go 1.23.2, BusyBox v1.37.0;
Go-Modulziel bleibt `go 1.22`. Der konkrete Laufstatus fuer die vollstaendige
Testsuite, Vet, Race-Pruefung und Cross-Builds steht in `PARITY-MATRIX.md`.

**Weiter offen:** keine vollstaendige TC-Matrix fuer alle Kernel-, iproute2-,
Qdisc- und NSS-Versionen; keine reale OpenWrt-/Qualcomm-NSS-Hardwareabnahme;
keine vollstaendige externe Aggregator-Referenz-Seed-Abnahme. Go141 ist ein
weiterer differenzgepruefter Portierungsschritt, keine Gesamtabnahme auf
funktionale 1:1-Paritaet.

---

## Go140 – Shell-/AWK-Paritaet in Conntrack, NSS-QoS, Netify, Domains und rpcd

Dieser Schritt setzt den Go139-Stand fort und schliesst mehrere konkret
reproduzierte Text-/Shell-Semantikabweichungen. Die Aenderungen sind bewusst
auf die nachfolgend genannten Aufrufpfade begrenzt; sie behaupten keine
vollstaendige Paritaet der jeweiligen Gesamtsysteme.

- **`conntrack_proc_identity`:** Die Header-Felder folgen AWK-Standard-FS;
  `spi=` wird wie im Original bis zum naechsten ASCII-Leerzeichen gelesen.
  Tab und NBSP innerhalb des SPI-Tokens werden nicht vorzeitig abgeschnitten.
  `TestParseProcSecurityAssociationMatchesBusyBoxAWKExplicitSpaceSemantics`
  vergleicht die Faelle direkt mit BusyBox-AWK.
- **`nss_qos_*`:** `dns_redirect_exclude` und `QDISC_OPTS` verwenden
  Shell-IFS-Wortteilung (Space/Tab/LF, nicht Unicode-Whitespace). Die
  `qos_opt_flag()`-Werte sind exakt und case-sensitive; `bulk_bytes` nimmt nur
  rohe ASCII-Ziffern an. Die `nf_conntrack_ftp`-Erkennung folgt dem
  `grep '^nf_conntrack_ftp'`-Praefixvertrag. Die Tests vergleichen die
  Shell-/grep-Ergebnisse mit BusyBox; `QDISC_OPTS` ist separat in
  `TestNSSQdiscOptionsUseShellIFSWordSplitting` abgedeckt.
- **`netify_filter`:** Proxy-Port-Listen werden wie `for p in $ATTR_PORTS`
  getrennt. Die Default-Filter-Normalisierung bildet die beiden AWK-Operationen
  auf ASCII-Leerzeichen ab; Tab und NBSP bleiben erhalten.
- **`domains_update`:** Das erste Pruefsummenfeld folgt dem ersten sed-Datensatz
  und POSIX-Whitespace-Verhalten. Die Erkennung des Updater-Prozesses bildet
  den originalen `tr '\000' ' '`-/`grep -E`-Suchvertrag ab.
- **`rpcd`:** Gruppenzeilen bleiben bytegetreu bis zum AWK-Regelausdruck (auch
  CR wird nicht wie bei `bufio.Scanner` entfernt). `/proc/uptime`, die
  4096-Byte-Freshness-Pruefung, Command-Substitution, CR-Behandlung der
  Statusdatei und die `n`-/`skip`-Sanitisierung folgen den jeweiligen
  Shell-/sed-/AWK-Regeln. Der History-Reader bildet `tail -n` und AWK-Zeilen-
  Selektion nach; Dimensionen werden mit denselben Marker-`substr()`-Splices
  ausgeschnitten und `slim` nutzt den originalen Related-Listen-Regex. Damit
  bleiben auch JSON-Key-Reihenfolge und Zahlenschreibweise der Buckets erhalten.
  `TestRPCHistoryTextTransformMatchesShippedBusyBoxAWK` und
  `TestRPCHistoryPaginationMatchesShippedBusyBoxAWK` vergleichen direkt gegen
  den ausgelieferten BusyBox-AWK-Block, inkl. Bytebudget und `nextSkip`.
- **OpenWrt-Paketlayout:** `openwrt/trafficchart` ist executable (0755), wie
  `make verify-layout` es erwartet.

Verifiziert in dieser Umgebung: Go 1.23.2 (Modulziel Go 1.22), BusyBox v1.37.0.
Die aktuelle Verifikationsliste steht in `PARITY-MATRIX.md`; sie wird nach den
abschliessenden Suite-/Vet-/Race-/Cross-Build-Laeufen aktualisiert.

**Weiter offen:** keine Gesamtabnahme auf OpenWrt-/Qualcomm-NSS-Hardware;
keine vollstaendige Differentialabdeckung aller Conntrack-, NSS-QoS-, Netify-
und Domains-Updater-Aufrufpfade. Auch die gesamte TC-Qdisc-/Backend-/cfg-
Matrix, externe Aggregator-Referenz-Seeds und weitere rpcd-/History-Randfaelle
sind nicht vollstaendig abgenommen. Go140 ist ein weiterer Portierungsschritt,
keine behauptete 1:1-Gesamtabnahme.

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

## Go138 – Konfigurationslisten, Warn-Keywords, Resolver- und Port-Listen wie das Original

Fortsetzung des Feldtrennungs-Audits fuer die Optionen aus `tc_cfg`/`trafficchart-agg`.
Jede Stelle wurde gegen die echten Originalfunktionen unter BusyBox geprueft.

Abweichungen in Go (vorher) und Korrektur:
- `config_validation.go`: `tc_cfg_valid` prueft `list`/`groups` per `for t in $3`
  (Shell-IFS); Go nutzte `strings.Fields`. Jetzt `shellFields()`.
- `config_validation.go`: `tc_cfg` blankt `groups` nur bei `*" none "*` (Leerzeichen
  als Trenner; Tab/Newline nicht) und tut das bei explizitem Environment-Override
  ohne Validierung. Go matchte jedes Whitespace und nur bei gueltigem Wert.
- `config.go` `ALERT_KEYWORDS`: Original `split(.., /[ ,\t\r\n]+/)`; Go trennte
  zusaetzlich an `;`. Neu `alertKeywordTerms()`.
- `alerts.go` `legacyAlertMatch`: Original trimmt Terme nicht (NBSP/VT/FF bleiben
  Teil des Terms), `tolower()` und `?` arbeiten byteweise; Go trimmte, nutzte
  Unicode-Kleinschreibung und `?` = ein Rune (`caf?` traf `café`). Jetzt
  `asciiLower()` plus bytebasierter `globMatchBytes()` (`?` trifft auch Newline).
- `config.go` `DNS_RESOLVERS`: Original `split(.., /[ ,\t]+/)`; Go trennte an `;`
  statt Tab. Neu `dnsResolverTokens()`.
- `config.go` `L2_CANDIDATES`: Original `split(.., " ")`; jetzt `awkFields()`.
- `config.go` `parsePortList`: Original `load_port_set()` trennt auch an `\r`.
- `config.go` DHCP-Resolver-Erkennung: `dhcp_option`-Schluesselwoerter
  (`6`, `option:dns-server`, `dns-server`) exakt/case-sensitive ohne Trim, Token
  nur an Space/Tab; `dns`-Liste ohne Komma-Aufspaltung (Original: Komma bleibt im
  Token und verfehlt `^[0-9A-Fa-f:.]+$`).

Tests: `config_list_parity_test.go` (`TestListAndGroupsConfigMatchShippedTCCfg`),
`alert_keywords_parity_test.go` (ueber 1.500 Keyword/Wert-Paare gegen die
extrahierten `glob_ere`/`legacy_alert_match`), `config_lists_parity_test.go`
(Resolver-Split, `load_port_set`, DHCP-awk-Block mit echtem `uci show`-Format).
Negativkontrolle mit altem Code: `tc_cfg`-Test 9 FAIL; Resolver/Ports/DHCP je FAIL.

Bewusst nicht angeglichen: `::`-Resolver (Go verwirft unspezifizierte Adressen,
das Original reicht sie durch; als Lookup-Schluessel wirkungslos); Tokens, die
`^[0-9A-Fa-f:.]+$` erfuellen aber keine IP sind (Go verwirft, Original behaelt;
nie als Client-Schluessel treffend). `awk -v` Escape-Verarbeitung (`\n`, `\t` in
Umgebungswerten) ist nicht nachgebildet. Shell-Globbing bei `for t in $3` ebenfalls nicht.
`LAN_IFACES`/`LAN_CIDRS`/`ROUTER_IPS`: kein Gegenstueck in den Originalskripten gefunden.

Noch offen (`strings.Fields`): tc.go-Parser (ip/qdisc), conntrack_proc_identity,
nss_qos_*, netify_filter, domains_update (cmdline), rpcd; `tc_resolve_cached`.

Verifiziert (Go 1.22.2, BusyBox v1.36.1): `go test -p 1 ./...` PASS, `go vet`
PASS, `gofmt` sauber, Cross-Builds amd64/arm64/armv7/mipsle PASS.
Nicht behauptet: vollstaendige Systemparitaet, Race-Lauf, Hardwarevalidierung.

---

## Go137 – Mount-Erkennung, VmRSS, Proxy-Ports, Kalibrierzeile: Feldtrennung wie das Original

Fortsetzung des `strings.Fields`-Audits (Go133-136). Jede Stelle wurde gegen
das echte Original unter BusyBox geprueft; nur reale Abweichungen wurden geaendert.

Abweichungen in Go (vorher) und Korrektur:
- `history_persist.go` `requiredMountForTargetFrom`: Original
  `awk '{ print $2 }' /proc/mounts | grep -E '^/[A-Za-z0-9._/-]+$'`. Ein
  Mountpoint mit rohem NBSP/NEL (der Kernel escaped nur Space/Tab/NL/Backslash)
  blieb in awk ein Feld und wurde vom grep verworfen; Go zerlegte ihn und
  uebernahm den Praefix (`/mnt/a`) als erforderlichen Mount. Jetzt `awkFields()`.
- `history_persist.go` `isExactMountIn`: Original `mount_is_exact()` mit
  `split(line, fields, /[[:space:]]+/)` und `fields[2]`; fuehrender Whitespace
  erzeugt ein leeres Feld 1 (Feld 2 verschiebt sich). Neu `awkSplitSpaceRegex()`.
- `memory.go` `readRSSKB`: Original `sed -n 's/^VmRSS:[[:space:]]*\([0-9][0-9]*\).*/\1/p'`.
  Go verlangte Whitespace + sauberes Zahlfeld, brach bei einer nicht passenden
  VmRSS-Zeile ab. Jetzt dieselbe Regex, Scan laeuft weiter wie bei sed.
- `capture.go` `captureProxyPorts`: Original `for p in $ATTR_PORTS` (Shell-IFS:
  Space/Tab/NL). `strings.Fields` trennte zusaetzlich an CR/VT/FF/NBSP/NEL
  (`443\r` wurde gueltig, `443<NBSP>8443` zwei Ports). Jetzt `shellFields()`.
- `linkaccount.go` `parseCalibrationLine`: Original `split(l, a, " ")`.
  Jetzt `awkFields()` (NBSP/NEL bleiben im Token).

Tests (alle gegen BusyBox sh/awk/sed, Datei `proc_text_parity_test.go`):
`TestAWKSplitSpaceRegexMatchesBusyBoxSplit`,
`TestRequiredMountFromProcMountsMatchesShippedPipeline`,
`TestIsExactMountInMatchesShippedMountIsExact`,
`TestReadRSSKBMatchesShippedSedExpression`,
`TestCaptureProxyPortsMatchShippedShellLoop`,
`TestCalibrationLineSplitMatchesBusyBoxSplitSpace`.
Negativkontrolle mit altem Code: Mount/RSS 9 FAIL, Proxy-Ports 3 FAIL.

Geprueft, bewusst unveraendert: `/proc/uptime`, `routeMetric` (eigener
Netlink-Text), `rdnsNameserversFromFile` (Original nutzt dig/nslookup, kein
resolv.conf-Parser, daher kein Vergleichsobjekt).
Noch offen (`strings.Fields`): tc.go-Parser (ip/qdisc), conntrack_proc_identity,
nss_qos_*, config*.go-Listen, netify_filter, domains_update (cmdline), rpcd.
Ausserdem weiterhin: `tc_resolve_cached`-Fallbackpfad.

Verifiziert (Go 1.22.2, BusyBox v1.36.1): `go test -p 1 ./...` PASS, `go vet`
PASS, `gofmt` sauber, Cross-Builds amd64/arm64/armv7/mipsle PASS.
Nicht behauptet: vollstaendige Systemparitaet, Race-Lauf, Hardwarevalidierung.

---

## Go136 – Default-Route-WAN-Erkennung wie `tc_detect_wan_dev` (awk-`exit`, Familie ueberspringen)

Audit des in Go135 offen gebliebenen Punkts `tc_detect_wan_dev`. Der Teil mit
konfiguriertem `wan_dev` ist in Go bereits aequivalent: `tc_resolve` probiert
dieselben drei Schritte (PPE-Port, PPE-Find, `tc_dev_of`) je Wort vorab, sodass
der Aufruf mit dem ganzen `$cfg` nichts Neues liefert (Mehrwort-Werte scheitern
dort am Zeichensatz-`case`, genau wie in Go). Der letzte Schritt wich ab:

Original: `ip -4/-6 route show default | awk '{ for (i=1;i<NF;i++) if ($i=="dev")
{ print $(i+1); exit } }'`, danach `case ''|*[!A-Za-z0-9._@-]*) continue` und
`[ -e "$SYSNET/$d" ]`. awk beendet beim ersten `dev <name>` der gesamten
Ausgabe; ist dieser eine Name leer, ungueltig oder nicht vorhanden, wird die
ganze Adressfamilie uebersprungen.

Abweichungen in Go (vorher), `tc.go` `defaultWAN()`:
- suchte ueber alle Routen/Felder weiter bis zum naechsten existierenden Geraet
  (`default dev ghost0` gefolgt von `default dev eth0` ergab `eth0`, Original:
  Familie uebersprungen, dann v6 bzw. kein Geraet);
- trennte Felder per `strings.Fields` (NBSP/NEL), awk nur an Space/Tab;
- Zeichensatzpruefung `[A-Za-z0-9._@-]` fehlte vor der Existenzpruefung.

Aenderung: `defaultWAN()` nutzt neue `firstAWKDevField()` (auf `awkFields()`
aufgebaut) und prueft Zeichensatz + Existenz genau einmal je Familie.

Test: `TestDefaultWANMatchesShippedTCDetectWANDev` fuehrt das echte
`tc_detect_wan_dev()` aus `trafficchart-common` unter BusyBox sh/awk aus (`ip`
gestubbt, kein `wan_dev`, kein ubus) und vergleicht 14 Faelle mit Go.
Negativkontrolle mit altem Code: 6 FAIL (missing first device x2, forbidden
character, NBSP, NEL, dev-token-as-value); mit Fix alle PASS.

Nicht erfasst: Geraetenamen > 15 Zeichen (Go: `tcIfaceRE` lehnt ab, Shell
nicht; durch IFNAMSIZ praktisch nicht beobachtbar); `tc_resolve_cached` ruft
`tc_detect_wan_dev` zusaetzlich fuer den Fallback-Cache auf (eigener Vergleich
offen); weiterhin offen aus Go133: aggregate.go (`/proc/uptime`),
history_persist.go (`/proc/mounts`), linkaccount.go, memory.go, tc.go-Parser,
conntrack_proc_identity_linux.go, route_linux.go, nss_qos_* (`strings.Fields`).

Verifiziert (Go 1.22.2, BusyBox v1.36.1): `go test -p 1 ./...` PASS, `go vet`
PASS, `gofmt` sauber, Cross-Builds amd64/arm64/armv7/mipsle PASS.
Nicht behauptet: vollstaendige Systemparitaet, Race-Lauf, Hardwarevalidierung.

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

## Go128 – AWK-Referenzextraktion und SNI-Duplikat-Differentialtest korrigiert

Go128 setzt den Go127-Stand fort. Beim ersten erneuten Gesamttest wurde sichtbar, dass `extractAWKFunction()` nur nicht-eingerueckte `function`-Zeilen als Funktionsgrenze erkannte. Die Originalprogramme sind innerhalb von Shell-Readern eingerueckt; der Extraktor fand dadurch die Funktion `learn()` im Original `trafficchart-sni` nicht. Die erste Korrektur uebersprang ausserdem Zeilen, weil der Scanner nach jeder Zeile erneut bis zur naechsten Newline sprang. Der finale Scanner verarbeitet jede Folgezeile und trimmt horizontale Einrueckung, bevor er die naechste AWK-Funktion erkennt.

Zusaetzlich hatte der neue SNI-Duplikat-Referenztest in einem Go-Raw-String `\\n` statt `\n` an AWK uebergeben. BusyBox gab deshalb die Escape-Sequenz literal aus und der Go-Test konnte COUNT-/ROW-Datensaetze nicht trennen. Das ist korrigiert; der Test extrahiert `learn()` aus dem Original, laedt 4096 doppelte Map-Zeilen, ruft die echte AWK-Funktion auf und vergleicht anschliessend `nmap` sowie die eindeutigen Map-Eintraege mit Go.

Neue bzw. gefixte Testfaelle:
- `TestSNIDuplicateRowsDriveEvictionCountLikeOriginalBusyBoxAWK`
- `TestFoldLiveDevicesMatchesShippedRowKeepOnTies` (bestaetigt den eingerueckten Funktions-Extraktor auch fuer den letzten Aggregator-Helper vor dem naechsten AWK-Block)
- gemeinsame Verwendung von `extractAWKFunction()` ueber Shell-Referenztests hinweg

Verifiziert fuer Go128:
- `go test -p 1 ./... -count=1 -timeout=180s`: PASS.
- `go vet ./...`: PASS.
- Fokussierte Race-Tests fuer SNI-/Aggregator-Differentialpfade: PASS.
- BusyBox-AWK-Differentialtests: PASS.
- `make verify-layout`: PASS.
- `sh -n openwrt/trafficchart`: PASS; Init-Adapter Dateimodus 755.
- Statische CGO-freie Linux-Cross-Builds: amd64, arm64, armv7, mipsle PASS.

Go128 ist ein Zwischenstand, keine abgeschlossene 1:1-Systemabnahme. Vollstaendige externe Aggregator-Referenz-Seeds und reale OpenWrt-/Qualcomm-NSS-Hardwarevalidierung bleiben offen.
