# Go201 – `get_domain_status` und `reset_history` End-to-End gegen das Original

Go201 liest den vollstaendigen `get_domain_status`-Block aus dem unveraenderten
`traffic-chart_original/luci.trafficchart` und vergleicht den Go-RPC-Einstieg
End-to-End mit genau diesem Skript. Der Test laeuft in einem privaten chroot,
damit beide Implementierungen die originalen, fest verdrahteten Pfade
`/tmp/trafficchart-db/state` und
`/var/run/trafficchart-domains.update.lock` verwenden koennen. Die Go-Seite
wird als echtes `trafficchartd`-Binary unter dem RPC-Symlink
`luci.trafficchart` gestartet; die Shell-Seite ist unveraendert.

## Gefundene systematische Abweichungen und Korrekturen

1. **Pfadvertrag.** Das Original kennt weder `TC_DOMAIN_STATE` noch
   `TC_DOMAIN_LOCK`. Go las diese Umgebungsvariablen bisher trotzdem aus.
   `get_domain_status` verwendet jetzt die festen Originalpfade; der E2E-Test
   setzt absichtlich falsche Override-Werte und bestaetigt, dass beide Seiten
   dieselben Dateien lesen.
2. **Antwortformat.** Das Shell-Original nutzt ein festes `printf`-Format. Die
   bisherige Go-Map-Serialisierung sortierte die JSON-Schluessel alphabetisch
   und wich damit in jeder Antwort ab, auch bei fehlender State-Datei. Go
   schreibt jetzt dieselbe Feldreihenfolge und dieselben Bytes.
3. **Sed-/Command-Substitution-Semantik.** `getv()` liefert alle passenden
   Zeilen, nicht nur den letzten doppelten Schluessel. Die Werte werden mit LF
   verbunden; nur nachlaufende LF-Zeichen werden wie bei `$(...)` entfernt.
   Auch ein nicht mit LF abgeschlossener letzter Eintrag wird gelesen.
4. **Zahlenformat.** Nichtdezimalwerte werden zu `0`; gueltige Dezimaltexte,
   einschliesslich fuehrender Nullen und sehr grosser Zahlen, werden roh in das
   `printf`-Format uebernommen. Go normalisiert sie nicht mehr fuer einen
   JSON-Encoder.
5. **JSON-Escaping.** Die Originalfunktion verdoppelt Backslashes, escaped
   Anfuehrungszeichen und entfernt CR. Andere Steuerzeichen werden nicht
   JSON-normalisiert. Go bildet genau diese Operationen nach.
6. **RUNNING-Pruefreihenfolge.** Der Vergleich mit `RUNNING` geschieht vor dem
   CR-Entfernen durch `json_escape`. Ein Statuswert `RUNNING\r` wird daher
   nicht als veralteter Lauf behandelt; CR wird erst fuer die Ausgabe entfernt.
7. **Lock-Datei.** Go oeffnet die Lock-Datei wie das Shell-`9>>LOCK` write-only,
   append und mit dem Prozess-umask-abhaengigen Modus 0666. Ein freier Lock
   macht `RUNNING` zu `FAILED`; ein gehaltener Updater-Lock laesst `RUNNING`
   bestehen.
8. **Zeitstempeltexte.** Die Texte werden vom RPC-Handler nicht neu formatiert,
   sondern bytegetreu aus dem State gelesen. Der E2E-Test erzeugt die
   Fixture-Zeittexte mit BusyBox-`date -u -d @1700000000` und vergleicht sie
   unveraendert.

## E2E-Abdeckung

Neuer Test: `TestRPCDomainStatusEndToEndMatchesUnmodifiedShellInChroot` in
`rpcd_domain_status_e2e_linux_test.go`. Verglichen werden die exakten stdout-
Bytes von `luci.trafficchart call get_domain_status` (unveraendertes Shell-
Original) und dem Go-RPC-Binary fuer:

- fehlende State-Datei und lesbares Verzeichnis statt State-Datei;
- Updater-Erfolgszustand mit BusyBox-`date`-Zeittexten;
- fehlerhafte numerische Felder, fuehrende Nullen, grosse Zahlen, Quotes,
  Backslashes und CRLF;
- doppelte Schluessel und fehlende Felder;
- ein nicht mit Newline abgeschlossener letzter State-Eintrag;
- leere, aber lesbare State-Datei;
- `RUNNING` ohne Lock (stale -> `FAILED`), mit gehaltenem Lock (`RUNNING`),
  sowie `RUNNING\r` (CR-Entfernung erst nach dem Statusvergleich).

## Verifikation

Bestanden:

- RPC-fokussierte Tests (`go test ./internal/traffic -run 'TestRPC'`);
- neuer `get_domain_status`-E2E-Test gegen das unveraenderte Original;
- Status-Tests mit Race Detector;
- Daemon-Pakettests;
- Testkompilierung aller Pakete (`go test ./... -run '^$'`);
- `go vet ./...` und `go build ./...`;
- `make verify-layout` und `sh -n traffic-chart_original/luci.trafficchart`.

## `reset_history` – vollstaendiger RPC-Ablauf gegen das Original

Der vollstaendige Shell-Block (einschliesslich `tc_mkdir_safe`) wurde ebenfalls
Zeile fuer Zeile gelesen und danach als unveraendertes BusyBox-Shell-Skript
gegen das echte Go-RPC-Binary verglichen. Anders als bei `get_domain_status`
ist `OUT_DIR` hier bewusst ueber `TC_OUT_DIR` konfigurierbar; beide Seiten
verwenden denselben jeweiligen Testpfad und denselben Host-`/proc`-Baum.

Korrekturen und abgeglichene Semantik:

1. **Prozessidentitaet.** Das Original validiert erst `kill -0 "$AGG_PID"`
   und liest dann woertlich `/proc/$AGG_PID/cmdline`. Eine PID mit fuehrenden
   Nullen kann deshalb trotz erfolgreichem `kill -0` am literal verwendeten
   procfs-Pfad scheitern. Go normalisiert den Text nicht mehr vor dieser
   Identitaetspruefung. Der Legacy-Prozess `trafficchart-agg` wird erkannt;
   der neue native `trafficchartd`-Hauptprozess wird fuer den Go-Port ebenfalls
   akzeptiert, waehrend positional gestartete Helper-Modi abgelehnt werden.
   Letzteres ist die notwendige Prozessnamen-Anpassung fuer das neue Binary;
   das alte Shell-Original kennt nur `trafficchart-agg`.
2. **Runtime-Verzeichnis.** `tc_mkdir_safe` (keine finale Symlink-Komponente,
   Verzeichnis anlegen falls fehlend) und das anschliessende `chmod 700` sind
   getrennte Schritte. Go bildet auch die beiden unterschiedlichen Fehlertexte
   `cannot create runtime directory` und
   `cannot set runtime directory permissions` getrennt ab.
3. **Request-Datei.** Der Request-Token hat die Form
   `AGG_PID.$$.$(date +%s)`. Go verwendet dieselben Komponenten: den geprueften
   PID-Text, die PID des RPC-Prozesses und Unix-Sekunden. Die Datei wird zuerst
   privat und vollstaendig geschrieben und danach per Hardlink atomar als
   `reset.req` veroeffentlicht. Eine vorhandene Datei bzw. ein Symlink wird
   nicht ueberschrieben.
4. **ACK-/Timeout-Schleife.** Das Original liest `reset.ack` genau 24-mal,
   jeweils vor einem einsekundigen Sleep, und fuehrt nach dem letzten Sleep
   keinen 25. Check aus. Go verwendet jetzt dieselbe Anzahl Checks und dieselbe
   Reihenfolge. Beim Timeout wird nur `reset.req` mit dem eigenen Token entfernt;
   ein fremder Request bleibt bestehen.
5. **Exitstatus.** Fehlerantworten werden wie im Shell-Block auf stdout
   ausgegeben und enden mit Exitstatus 1; sie werden nicht als erfolgreicher
   RPC-Aufruf mit Exitstatus 0 behandelt. Der Go-Symlink-Einstieg gibt fuer
   diese Antwort keinen zusaetzlichen Logtext auf stderr aus.

Neuer Test: `TestRPCResetHistoryEndToEndMatchesUnmodifiedShell` in
`rpcd_reset_history_e2e_linux_test.go`. Beide Seiten werden mit denselben
BusyBox-Applets ausgefuehrt. Ein kontrollierter Prozess mit Legacy-cmdline
`trafficchart-agg` simuliert den Aggregator; der Test quittiert Requests durch
Echo des tatsaechlich geschriebenen Tokens. Geprueft werden fehlende und
ungueltige PID-Datei, falscher Prozess, fuehrende Nullen im PID-Text,
bestehende Request-Datei, Symlink-Runtime-Verzeichnis, erfolgreicher ACK,
Request-Token und PID-Segmente, Unix-Zeitsekunden, `chmod 700`, sowie der
vollstaendige 24-Sekunden-Timeout mit tokengebundener Request-Loeschung.
Zusatztest: `TestRPCResetHistoryAggregatorCommandLineIdentity` fuer Legacy-
Aggregator, nativen Go-Daemon und Helper-Prozess.

## Verifikation Go201

Bestanden:

- `go test ./internal/traffic -run 'TestRPC'` (alle RPC-fokussierten Tests),
  einschliesslich beider E2E-Vergleiche und des 24-Sekunden-Timeouts;
- gezielter Race-Lauf fuer die Prozessidentitaets- und Domain-Status-Tests;
- `go test ./cmd/trafficchartd`;
- Testkompilierung aller Pakete (`go test ./... -run '^$'`);
- `go vet ./...` und `go build ./...`;
- `make verify-layout`, Init-Shellsyntax und gofmt.

Der kombinierte breite Race-Lauf fuer beide E2E-Harnesses ueberschritt das
Zeitlimit und gilt nicht als bestanden. Die vollstaendige `go test ./...`-Suite,
Cross-Architektur-Builds und Hardwaretests sind in diesem Stand nicht
abgenommen. `restart`, `update_domains` und `get_domain_groups` sind weiterhin
nicht Teil dieser beiden End-to-End-Vergleiche.
