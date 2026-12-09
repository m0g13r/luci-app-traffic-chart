# Router-CPU-Profil erfassen – Go422

Das Profil ist standardmäßig vollständig inaktiv. Es wird nur durch ein explizites `SIGUSR2` an `trafficchartd` gestartet.

Auf dem Router als root:

```sh
PID="$(pidof trafficchartd | awk '{print $1}')"
test -n "$PID" || { echo "trafficchartd läuft nicht"; exit 1; }
rm -f /tmp/trafficchartd-cpu.pprof
kill -USR2 "$PID"
sleep 35
ls -lh /tmp/trafficchartd-cpu.pprof
logread -e trafficchartd | grep -F 'CPU profile'
```

Das Profil zeichnet 30 Sekunden lang CPU-Samples auf. Währenddessen sollte normaler Netzwerkverkehr anliegen; keine künstlichen Downloads starten, sofern sie nicht zum üblichen Lastprofil gehören.

Datei vom Router auf den Analyse-PC kopieren:

```sh
scp root@ROUTER:/tmp/trafficchartd-cpu.pprof .
```

Auswertung mit einer installierten Go-Toolchain:

```sh
go tool pprof -top -nodecount=40 trafficchartd-cpu.pprof
go tool pprof -top -cum -nodecount=40 trafficchartd-cpu.pprof
```

Optional als Flamegraph (wenn graphviz installiert ist):

```sh
go tool pprof -svg trafficchartd-cpu.pprof > trafficchartd-cpu.svg
```

Das Profil enthält CPU-Anteile aus dem gesamten integrierten Daemon: Capture, Paket-Decoding, DPI/SNI/QUIC, Conntrack-Aggregation und Persistenz. Es liefert die Grundlage, um die nächste Optimierung an der tatsächlich dominanten Funktion auszurichten.

`dpi_risks` ist ein Integer-Schalter (`0` oder `1`), kein `auto`-Modus. Default: `0`.
