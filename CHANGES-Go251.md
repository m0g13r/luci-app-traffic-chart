# Go251 – `wan_dev`-Diagnose und ehrlicher Memory-Guard-Text

Go251 ist ein kleiner Portierungsschritt, gefunden durch statischen Quell-
vergleich auf Go250 (UI-Optionen, `tc_cfg`-Schluessel, `logger`-Meldungen,
Init-Skript); es wurden keine Laufzeittests als Suchverfahren benutzt.

## Befund des Vergleichs

- UI-Optionsnamen (`s.option(...)`) und alle `tc_cfg`-Schluessel sind in Go
  vollstaendig (`PERSIST_MOUNT` wird im Original gleich danach aus den Mounts
  abgeleitet und ist in Go als `requiredMountForTarget` abgedeckt).
- Von 30 Original-Meldungen ohne Textentsprechung betreffen die meisten
  `tcpdump`/`socat` (entfallen). Funktional gedeckt, nur anders formuliert:
  `invalid dns_iface`/`none of the configured ... exist` (capture.go), die
  Init-Pfade `service-startup` (Standardkonfiguration, Abbruch bei nicht
  loeschbarer `apps.map`, Netify-Filter) und der Flush beim Stoppen
  (SIGTERM + `term_timeout 30` statt `stop_service()`).

## Portiert

- `tc.go`, `detectedWANDevice()`: die Diagnose
  `option wan_dev is not a usable device - auto-detecting` wird an derselben
  Stelle wie in `tc_detect_wan_dev()` ausgegeben, wenn `wan_dev` gesetzt ist,
  aber weder als PPE-Port noch als `hw_ppe.qos`-WAN noch als Geraet aufloesbar
  ist. Wie in der Shell wiederholt sie sich bei jedem erneuten Aufruf der
  Erkennung. Die Prioritaetskette selbst war bereits identisch.
- `openwrt/trafficchart_config.js`: Die Beschreibung des Abschnitts "Memory
  guard" behauptete weiter, BusyBox-`awk` leake Speicher, und riet zur
  Installation von `gawk` ("the scripts use it automatically"). Das gilt im
  Go-Backend nicht (kein awk). Der Text beschreibt jetzt, was `memory.go`
  tut: Ueberwachung der `trafficchartd`-Prozesse (Aggregator, DNS/TLS-Capture,
  Application-Reader), geordneter Neustart bei Ueberschreitung, anschliessend
  Neustart durch den Init-Dienst. Optionen und Verhalten sind unveraendert.

## Nicht uebernommen / offen

- `DNS resolvers announced by DHCP: ...` (Log des Originals beim Auflisten der
  automatisch erkannten Resolver) hat in Go keine Entsprechung; die Auswertung
  der DHCP-Resolver selbst (`DNS_AUTO_RESOLVERS`) ist vorhanden.
- Meldungen zu fehlendem `trafficchart-tc` und zum `apps.map`-Versionsmarker
  sind mit dem Wegfall der Shell-Komponenten gegenstandslos.
- Nicht ausgefuehrt: die vollstaendige Laufzeitsuite, Race-Lauf,
  OpenWrt-SDK-/IPK-Build und NSS/PPE-Hardware. Keine vollstaendige
  1:1-Paritaet belegt.

## Verifikation dieses Laufs

`gofmt`, `go vet ./...` (amd64, arm, arm64, mipsle), `make verify-layout`,
`node --check` der UI-Datei und ein begrenzter Testlauf
(`WAN|DetectedWAN|DefaultWAN|TCResolve|PPE`) bestanden.
