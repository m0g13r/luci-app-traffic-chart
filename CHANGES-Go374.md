# Go374 – Traffic Chart ersetzt den Netifyd-Laufzeitpfad

Go374 korrigiert die Service-Architektur: Traffic Chart startet und verwendet
keinen externen `netifyd` mehr. Die Erkennung und Paketaufnahme liegen im
Traffic-Chart-Go-Dienst.

## Entfernte Laufzeitabhängigkeiten

- Das OpenWrt-Init-Skript sucht weder `/usr/bin/netifyd` noch dessen Unix-Sockets.
- `service-startup` gibt einen 6-Feld-Plan aus: Dienst, native App-Namen,
  DNS-Namen, Reverse-DNS, Domain-Updater und Update-Intervall.
- `procd` startet für App-/DNS-/SNI-Erkennung nur `trafficchartd capture`.
  Es gibt keinen separaten `trafficchartd apps`-Prozess.
- Das automatische Ändern fremder `netifyd`-Capture-Filter und der asynchrone
  Neustart von `/etc/init.d/netifyd` wurden entfernt.
- Der Netify-Socket-Reader, die Socket-Erkennung und der `netify-filter`-
  Helperpfad wurden aus der aktiven Laufzeit entfernt.
- Veraltete `apps.map`-Snapshots werden beim Start entfernt, damit keine
  Labels aus früheren Netifyd-Versionen weiterleben.
- Optionale, Netify-kompatible statische Katalogimporte verwenden nun den
  Traffic-Chart-Konfigurationsbaum `/etc/trafficchart/...` statt `/etc/netifyd`.

## Beibehaltene Kompatibilität

Die Trennung der nDPI-Detector-IDs und Netify-Protocol-/Application-IDs bleibt
als Adapter bestehen. Traffic Chart kann außerdem Flow-JSON im Netify-Stil und
einen optionalen lokalen Netify-kompatiblen Socket **selbst veröffentlichen**.
Das ist eine ausgehende Schnittstelle; sie liest keine Netifyd-Daten und startet
keinen Netifyd-Prozess. Der alte Parser für `apps.map` bleibt als read-only
Kompatibilitäts-/Parity-Code im Aggregator; der neue Startup-Pfad entfernt
seine Snapshots und hat keinen Prozess, der sie erneut aus einem Netifyd-Socket
befüllt.

Die Paket-DPI bleibt eine eigenständige Go-Implementierung mit portierten und
nDPI-inspirierten Regeln. Es wird kein `libndpi` gelinkt oder eingebettet. Diese
Änderung macht den Dienst unabhängig von Netifyd, behauptet aber ausdrücklich
keine vollständige nDPI-Funktionsparität.

## Verifikation und Grenzen

- Gezielte Tests für den 6-Feld-Startplan, Map-Bereinigung und Service-Vorbereitung.
- Aktualisierter OpenWrt-Init-/procd-Test: App- und DNS-Erkennung nutzen genau
  einen eigenen Capture-Prozess; kein `apps`- oder Netifyd-Prozess.
- `go.mod` bleibt `go 1.22`; OpenWrt 24.10 bleibt Mindestziel.
- Die gezielten Service-/Init-Tests für den 6-Feld-Startvertrag und den
  nativen Capture-Prozess bestehen. `go build`, `go vet`, die Paketprüfung und
  das OpenWrt-24.10.6-SDK-Orchestrierungs-Fixture bestehen ebenfalls.
- Für Build, Vet und ausgewählte Tests wurde wegen des nicht erreichbaren
  Go-Modulproxys ein temporärer API-Compile-Stub für
  `github.com/corazawaf/libinjection-go` außerhalb des Archivs verwendet. Er
  liefert keine SQLi-Erkennung; SQLi-Verhalten ist damit nicht verifiziert.
- Die vollständige `go test`-Ausführung lief etwa 150 Sekunden und schlug fehl.
  Es gab unter anderem Paritätsfehler in Aggregator-/AWK-Ausgaben,
  Reverse-DNS-Ausgabe, SNI-/TLS-Fingerprint-Ausgabe, SSH-Detektionsfenster und
  Token-Erkennung. Drei SQLi-Tests scheiterten erwartungsgemäß mit dem Stub.
  Ein RPC-End-to-End-Test konnte seinen Hilfsdaemon nicht bauen, weil dieser
  die echte Modulabhängigkeit aus dem nicht erreichbaren Proxy laden wollte.
  Es wurde nicht ermittelt, welche der übrigen Paritätsfehler bereits im
  Go373-Basisstand vorhanden waren; sie werden daher nicht als Altfehler
  ausgegeben.
- Das OpenWrt-24.10.6-SDK-Skript ist ein Orchestrierungs-Fixture, kein echter
  SDK-Build. Ein installierbares IPK und ein Live-Routertest sind nicht
  bestätigt.

