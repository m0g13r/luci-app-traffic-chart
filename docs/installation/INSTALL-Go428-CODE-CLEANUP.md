# Go428 – Build und Installation

Go428 ist eine Quellcode-Bereinigung gegenüber Go427; es enthält keine beabsichtigte Änderung des Traffic-Chart-Laufzeitverhaltens. Eine Installation ist daher nicht erforderlich, um ein Funktions- oder CPU-Upgrade zu erhalten. Das Binary wird für die ARMv7-EABI5-Architektur bereitgestellt; andere Gerätearchitekturen müssen über das jeweilige OpenWrt-SDK gebaut werden.

## Binary prüfen

Auf dem Build-Rechner im Projektverzeichnis:

```sh
sha256sum -c bin/trafficchartd-go428-armv7.sha256
file bin/trafficchartd-go428-armv7
```

SHA-256: `690270d495fa1e432c2d4f287307ac0f1efe970bd11ab046d21e7fc2bcc31c3b`.

## Optionaler manueller Austausch auf ARMv7

Nur auf einem passenden ARMv7-EABI5-Gerät ausführen. Vorher Architektur und aktuelle Installationspfade prüfen. Der Austausch ist eine manuelle Binary-Installation und ersetzt keinen OpenWrt-Paketbau/-Test.

```sh
scp bin/trafficchartd-go428-armv7 root@ROUTER:/tmp/trafficchartd-go428
ssh root@ROUTER
/etc/init.d/trafficchart stop
cp /usr/bin/trafficchartd /usr/bin/trafficchartd.go427.bak
install -m 0755 /tmp/trafficchartd-go428 /usr/bin/trafficchartd.new
mv /usr/bin/trafficchartd.new /usr/bin/trafficchartd
/etc/init.d/trafficchart start
logread -e 'Go428' | tail -20
```

Rollback:

```sh
/etc/init.d/trafficchart stop
cp /usr/bin/trafficchartd.go427.bak /usr/bin/trafficchartd
/etc/init.d/trafficchart start
```

Ein Live-Router-Test wurde für Go428 nicht ausgeführt. Die vollständige Test-/Build-Abnahme steht in `ABNAHME-Go428.md`.
