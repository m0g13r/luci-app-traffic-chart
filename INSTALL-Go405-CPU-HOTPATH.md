# Installation – Go405 CPU-Hotpath-Follow-up v2

Diese Binärdatei ist für Linux ARMv7 (32-bit), statisch gelinkt. Sie gehört zum vorhandenen Single-Path-Service, bei dem Capture und Aggregator im selben `trafficchartd`-Backend laufen.

**Voraussetzung:** Auf dem Router läuft bereits der passende Single-Path-Stand mit `/etc/init.d/trafficchart`, der `/usr/bin/trafficchartd` startet. Dieses Update benötigt keine Änderung am init-Skript. Nicht über eine klassische Go405-Installation mit separatem `trafficchartd capture`-Prozess legen.

## Datei übertragen

Vom PC:

```sh
scp trafficchartd-go405-cpu-followup-v2-armv7 root@ROUTER:/tmp/trafficchartd-go405-cpu-followup-v2-armv7
```

`ROUTER` durch Hostname oder IP-Adresse ersetzen.

## Auf dem Router installieren

```sh
/etc/init.d/trafficchart stop
cp -p /usr/bin/trafficchartd /usr/bin/trafficchartd.before-cpu-followup-v2
install -m 0755 /tmp/trafficchartd-go405-cpu-followup-v2-armv7 /usr/bin/trafficchartd.new
mv /usr/bin/trafficchartd.new /usr/bin/trafficchartd
/etc/init.d/trafficchart start
```

## Rollback

```sh
/etc/init.d/trafficchart stop
cp -p /usr/bin/trafficchartd.before-cpu-followup-v2 /usr/bin/trafficchartd
/etc/init.d/trafficchart start
```

## Identität der gelieferten Binärdatei

SHA-256:

```text
60b52b72ee20c38bcb51dc6ef9cf9866d954e6c896c7b0a29033b289a717c205
```

Gebaut mit `CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7`, statisch verlinkt; ELF32 ARM EABI5.

Dies ist weiterhin ein Performance-Kandidat, noch keine produktive R7800-Abnahme. Die lokal gemessenen Mikrobenchmarks sind kein Ersatz für den A/B-Lauf auf dem Router.
