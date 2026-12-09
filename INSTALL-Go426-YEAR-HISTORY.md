# Go426 – Installation und Prüfung

Das mitgelieferte Zielbinary ist ein statisch gelinktes Linux/ARMv7-EABI5-Programm für passende OpenWrt-ARMv7-Geräte. Für andere Architekturen muss das OpenWrt-Paket im jeweiligen Ziel-SDK gebaut werden.

## Binary prüfen und übertragen

Auf dem Build-Rechner:

```sh
sha256sum -c bin/trafficchartd-go426-armv7.sha256
scp bin/trafficchartd-go426-armv7 root@D4_R0ut3r:/tmp/trafficchartd-go426
```

Auf dem Router (vorher sicherstellen, dass das Zielgerät ARMv7/EABI5 verwendet):

```sh
/etc/init.d/trafficchart stop
cp /usr/bin/trafficchartd /usr/bin/trafficchartd.go425.bak
install -m 0755 /tmp/trafficchartd-go426 /usr/bin/trafficchartd.new
mv /usr/bin/trafficchartd.new /usr/bin/trafficchartd
/etc/init.d/trafficchart start
logread -e 'Go426' | tail -20
```

Zur Rückkehr:

```sh
/etc/init.d/trafficchart stop
cp /usr/bin/trafficchartd.go425.bak /usr/bin/trafficchartd
/etc/init.d/trafficchart start
```

## Jahresansicht

- Nicht die History löschen. Der Bestand bleibt lesbar und kompatibel.
- Neue Tages-Buckets werden mit bis zu 64 regulären Apps und Zielen (jeweils bis zu 8 Warn-Kandidaten zusätzlich) sowie 32 regulären Geräten plus bis zu 8 Warn-Geräten geschrieben.
- Alte tägliche Buckets behalten ihre bisherigen `(other)`-Summen. Diese lassen sich nicht rückwirkend auflösen.
- Nach dem nächsten Tagesabschluss prüfen, ob Tages-Buckets in `history_1d.json` mehr als 12 einzelne App-Schlüssel enthalten. Die Jahresansicht wird mit den neu geschriebenen Tagesdaten schrittweise aussagekräftiger.

## Messung nach Installation

Nach normalem Start und Abschluss etwaiger Restore-Arbeiten dieselbe 60-Sekunden-`/proc`-CPU-Messung sowie ein 30-Sekunden-pprof ausführen. Für die Jahresansicht zusätzlich `history_1d.json` vor und nach einem Tagesabschluss vergleichen; `history.json` und `history_1h.json` sollen ihre bisherigen Top-K-Grenzen beibehalten.
