# Go222 – NSS/SQM-Start- und Hotplug-Guard-Parität

Go222 korrigiert zwei konkrete Unterschiede zwischen dem Go-Helper und dem
unveränderten `traffic-chart_original/nss-trafficchart.qos`.

## 1. Leeres `IFACE` hat Shell-Exitstatus 1

Das Original beginnt `sqm_start()` mit `[ -n "$IFACE" ] || return`. Ist
`IFACE` leer, liefert das nackte `return` den Status des fehlgeschlagenen
Tests: **1**, ohne Diagnoseausgabe und ohne weitere Lifecycle-Aktion. Go
behandelte diesen Fall zuvor fälschlich als Erfolg (Status 0). `runNSSQoSStart`
verwendet jetzt einen stillen Fehler mit `ExitStatus() == 1`; der vorhandene
Helper-Dispatcher gibt den gleichen Prozessstatus ohne Logzeile zurück.

## 2. Hotplug-Guard fragt `tc qdisc show dev nssifb` ab

Das Shell-Original entscheidet anhand des Exitstatus von `tc qdisc show dev
nssifb`. Ein erfolgreicher Dump – auch wenn das Device nur eine `noqueue`-
Qdisc besitzt – beendet den Hotplug-Start ohne Änderungen. Ein fehlgeschlagener
Qdisc-Dump lässt den Start dagegen weiterlaufen. Die frühere Go-Prüfung über
`net.InterfaceByName()` bildete diese Grenze nicht ab: Interface-Existenz ist
nicht gleich erfolgreicher Qdisc-Abfrage.

Go fragt nun den Qdisc-Bestand für genau den `nssifb`-Interfaceindex über
rtnetlink ab. `kernelTCQdiscDumpForInterface()` unterstützt dafür einen
`tcmsg`-ifindex; der globale Collector-Dump bleibt über Index 0 unverändert.
Ein nicht vorhandenes Device oder ein fehlerhafter Netlink-Dump wird wie ein
fehlgeschlagenes `tc qdisc show` behandelt und lässt den Start weiterlaufen.

## 3. Go221-Auditkorrektur

Der direkte Vergleich der Go220- und Go221-Archive zeigt, dass in Go221 keine
Go-Produktivdatei geändert wurde. Geändert wurden genau drei Testdateien:

- `go/internal/traffic/config_test.go`
- `go/internal/traffic/domains_update_test.go`
- `go/internal/traffic/history_persist_attach_parity_test.go`

Die Proxy-Attributionsfelder `qrpVal` und `qvWifi`, `syncSamplesToPool` sowie
der 400-Szenarien-BusyBox-AWK-Test waren bereits in Go220 vorhanden. Die
Go221-Änderungsnotiz hatte diese vorhandene Funktionalität irrtümlich als neue
Produktivportierung dargestellt. Go221 bleibt ein Test-/Resilienz-Update;
diese Korrektur ist zusätzlich in `CHANGES-Go221.md` und den README-Dateien
dokumentiert.

## 4. Verifikation dieses Go222-Stands

Bestanden:

- `go test ./internal/traffic -run 'TestNSSQoS|TestShowNSSQdisc|TestNSSHotplugShellGuard|TestKernelTCQdiscDump' -count=1 -v`
- `go test ./... -run '^$' -count=1` (Kompilierung beider Go-Testpakete; keine Laufzeittests)
- `go vet ./...`
- `CGO_ENABLED=0 go build ./...`
- echter Binary-Aufruf `trafficchartd sqm-nss-start` mit leerem IFACE: Exitstatus 1, leere Ausgabe
- `make verify-layout` aus `go/`
- `make install` in ein sauberes `DESTDIR`; `trafficchart-domains-update` und
  `rpcd/luci.trafficchart` zeigen auf `trafficchartd`
- statische Linux-Builds: amd64, arm64, ARMv7 und MIPSLE-softfloat
- `busybox sh -n` und `bash -n` für die OpenWrt-Shell-Adapter

Nicht bestanden bzw. nicht abgeschlossen:

- Der fokussierte Race-Lauf wurde vom 300-Sekunden-Ausführungslimit beendet;
  es liegt dafür kein Testergebnis vor.
- `go test ./...` wurde in diesem Go222-Schritt nicht als vollständiger
  Laufzeittest abgeschlossen. Die reine Paketkompilierung ist kein Ersatz.
- Drei optionale Live-Netfilter-/Packet-Tests wurden übersprungen, weil sie
  ausdrücklich einen isolierten Network Namespace und gesetzte
  `TRAFFICCHART_LIVE_NFT_TEST`-Variablen erfordern.
- Reale OpenWrt-/SQM-/Qualcomm-NSS-/PPE-Hardware ist nicht verfügbar und wurde
  nicht abgenommen.

Go222 ist damit eine belegte Korrektur dieser zwei NSS/SQM-Startpfade, keine
Behauptung vollständiger funktionaler 1:1-Parität.
