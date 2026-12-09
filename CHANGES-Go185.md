# Go185 – Aggregator-Start-/Stop-Lifecycle und Prozessgeneration portiert

Go185 portiert einen bisher nicht abgebildeten Teil des Prozesslebenszyklus aus
`trafficchart-agg` in den Go-Daemon. Das Original wartet beim Start bis zu 20
Sekunden auf eine noch laufende Vorgängerinstanz, entfernt anschliessend
`stop.req` und `reset.req` der alten Generation und schreibt erst danach die
neue `agg.pid`. Im Go184-Stand wurde `agg.pid` sofort ueberschrieben. Dadurch
konnte eine noch flushende Vorgängerinstanz von der neuen Instanz ueberholt
werden.

## Produktivcode-Aenderungen

- **Startup-Guard:** `waitForPreviousAggregator()` liest `agg.pid` mit derselben
  Shell-Ziffernvalidierung (nur abschliessende LF-Zeichen werden entfernt),
  erkennt sowohl den alten `trafficchart-agg`-Shellprozess als auch den neuen
  `trafficchartd`-Hauptprozess und wartet maximal 20 x 1 Sekunde.
- **Generationsbereinigung:** Nach dem Warten entfernt Go `stop.req` und
  `reset.req` wie das Original vor der Uebernahme der neuen PID-Generation.
- **Generationseigentum:** Der Daemon prueft beim Timer-Wakeup, ob `agg.pid`
  noch zu seiner PID gehoert. Eine abgeloeste alte Generation beendet sich,
  ohne Stop-/Reset-Anfragen der neuen Instanz zu konsumieren.
- **Sicheres PID-Cleanup:** Beim Beenden entfernt ein Prozess `agg.pid` nur,
  wenn die Datei weiterhin seine eigene PID enthaelt. Eine alte Generation
  kann damit nicht die PID-Datei ihres Nachfolgers loeschen.
- **Stop-Protokoll:** Ein leeres oder nichtleeres, lesbares `stop.req` wird am
  naechsten Poll-Timer-Rand erkannt. SIGTERM/SIGINT/SIGHUP folgen derselben
  Semantik: der aktuelle Poll-Intervall wird nicht mitten im Zyklus
  abgeschnitten; anschliessend werden offene History-Buckets und
  Persistenzziele ueber `CloseAllHistoryAt()` final geschrieben.

## Regressionstests

`cmd/trafficchartd/main_test.go` deckt ab:
- Warteverhalten und 20-Sekunden-Grenze des Vorgängerprozesses;
- shellgetreue PID-Validierung inklusive CR, Spaces und Vorzeichen;
- Erkennung des alten Shell- und neuen Go-Aggregatorprozesses, aber keine
  Verwechslung mit `apps`-/`capture`-Helpern;
- Entfernen nur der generationsgebundenen `stop.req`-/`reset.req`-Dateien;
- Behandlung einer leeren `stop.req`-Datei;
- PID-Eigentum und Schutz der PID-Datei einer neueren Generation.

## Verifikation in Go185

Bestanden:
- `go test ./cmd/trafficchartd -count=1`;
- Formatierung (`gofmt`) der geaenderten Go-Dateien.

Noch auszufuehren/nicht als bestanden behauptet:
- vollstaendige Projekttestsuite und projektweites `go vet`;
- OpenWrt-Cross-Builds und reale procd-/NSS-Hardwaretests.

Go185 portiert echte Start-/Stop-Lifecycle-Logik aus dem Shell/AWK-Original.
Es ist weiterhin keine Gesamtabnahme der funktionalen 1:1-Paritaet.
