# Go211 – RDNS: Resolver-Tool-Parität mit dem Shell-Worker

Go211 portiert den produktiven Reverse-DNS-Lookup jetzt entlang des tatsaechlich
installierten Resolver-Applets aus `trafficchart-rdns`. Der Go-Worker hatte
zuvor unabhaengig von der OpenWrt-Installation einen eigenen DNS-Wire-Resolver
verwendet. Das wich vom Shell-Original ab, das beim Start genau ein Werkzeug in
der Reihenfolge `dig` → `drill` → `nslookup` waehlt und RDNS deaktiviert, wenn
keines davon verfuegbar ist.

Der Go-Pfad waehlt dieselben Werkzeuge beim Start, erkennt `timeout` unabhaengig
und verwendet es nur, wenn es im Start-`PATH` vorhanden ist. Die leeren
`PATH`-Komponenten einschliesslich `PATH=""` werden wie in BusyBox-ash als Suche
im aktuellen Verzeichnis behandelt; bei nicht gesetztem `PATH` wird der
Default-Pfad der Ziel-Shell ermittelt. Das ist auch bei der spaeteren Ausfuehrung
wichtig: Go fuehrt den selektierten Pfad explizit aus, statt die shell-aehnliche
Suche durch `exec.ErrDot` ungewollt zu blockieren. Der effektive Shell-PATH
wird auch an `timeout` und das Resolver-Programm exportiert, selbst wenn er
urspruenglich nicht in der Daemon-Umgebung gesetzt war.

Die Argumente entsprechen den Shell-Aufrufen: `dig +short +time=2 +tries=1`
mit optionalem `@RDNS_SERVER` und `-x`; `drill` mit optionalem Resolver und
`-x`; `nslookup` mit Adresse und optionalem Resolver. Die historische
Zeichenklassenpruefung fuer `RDNS_SERVER` bleibt erhalten. Ohne `timeout`
wird keines kuenstlich in Go erzwungen; mit installiertem Applet wird
`timeout 3` vorgeschaltet.

Auch die Startdiagnosen laufen jetzt ueber den originalen Shell-Aufruf
`logger -t trafficchart`; damit bleiben sowohl das Argument-Layout als auch die
Shell-Fehlerdiagnose erhalten, falls `logger` fehlt. Die fruehen Zweige
`RDNS_NAMES != 1` und „kein Resolver-Tool vorhanden“ liegen im Original vor
dem Signal-Trap. Go wartet dort deshalb ohne `signal.NotifyContext` und wird
vom Supervisor mit normaler SIGTERM-Semantik beendet. Erst nachdem ein
Resolver-Tool gewaehlt und der Startzeitpunkt gesetzt ist, wird der
TERM/INT/HUP-Handler aktiviert.

Die Ausgaben werden wie in den jeweiligen Shell-/AWK-Pipelines ausgewertet:
`dig` nimmt den ersten Datensatz, `drill` den ersten PTR-Record, `nslookup`
die erste `name =`- oder `Name:`-Zeile. Danach gilt derselbe erste-Feld-,
ASCII-Kleinschreibungs-, Punkt- und Namensvalidierungsfilter. Ein fehlerhafter
erster Treffer wird nicht durch einen spaeteren ersetzt. Auch stdout eines
Resolver-Prozesses mit Fehler-Exitstatus wird weiter ausgewertet, wie es die
Shell-Pipeline mit abschliessendem AWK tut.

Neue Tests extrahieren sowohl den unveraenderten Startup-Auswahlblock als auch
die originale `rdns_lookup()`-Funktion aus `traffic-chart_original/trafficchart-rdns`
und vergleichen sie unter BusyBox-ash/BusyBox-awk mit dem Go-Verhalten. Zusaetzlich
werden Tool-Prioritaet, fehlende Tools, `PATH`-Randfaelle (explizit leer und
nicht gesetzt), Logger-Argument-Trace, Argument-Trace der Resolver, optionaler
Timeout, Resolver-Server, ungueltige Serverwerte und nicht-null
Resolver-Exitstatus geprueft. Der bisherige DNS-Wire-Code bleibt fuer bestehende
Wire-Level-Tests erhalten; `runRDNS()` nutzt ihn nicht mehr als produktiven
Ersatz fuer die vom Original ausgewaehlten Werkzeuge.

## Verifikation

Bestanden:

- `go test ./internal/traffic -run 'RDNS|ReversePTR' -count=1 -timeout=120s`
  (einschliesslich Logger-, PATH-Export-, unset-PATH- und Signal-Trap-Grenztests)
- derselbe RDNS-/ReversePTR-Filter mit `-race`
- `go test ./cmd/trafficchartd -count=1 -timeout=120s`
- Testkompilierung von `internal/traffic` mit `-run '^$'`
- `go vet ./...`
- `go build ./...`
- `make verify-layout`
- `sh -n ../openwrt/trafficchart`

Die vollstaendige `go test ./...`-Suite wurde in diesem Schritt nicht
abgeschlossen. Reale OpenWrt-Router mit den unterschiedlichen `dig`-, `drill`-
und `nslookup`-Implementierungen sowie NSS-/PPE-Hardware wurden nicht getestet.
Go211 schliesst damit eine konkrete produktive RDNS-Abweichung; es ist keine
Abnahme vollstaendiger funktionaler 1:1-Systemparitaet.
