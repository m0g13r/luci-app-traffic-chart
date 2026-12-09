# Go427 – Installation und Prüfung

Das mitgelieferte Zielbinary ist ein statisch gelinktes Linux/ARMv7-EABI-Programm für passende OpenWrt-ARMv7-Geräte. Für andere Architekturen muss das OpenWrt-Paket im jeweiligen Ziel-SDK gebaut werden.

## Binary prüfen und übertragen

Auf dem Build-Rechner:

```sh
sha256sum -c bin/trafficchartd-go427-armv7.sha256
scp bin/trafficchartd-go427-armv7 root@D4_R0ut3r:/tmp/trafficchartd-go427
```

Auf dem Router (Architektur des Zielgeräts vorher prüfen):

```sh
/etc/init.d/trafficchart stop
cp /usr/bin/trafficchartd /usr/bin/trafficchartd.go426.bak
install -m 0755 /tmp/trafficchartd-go427 /usr/bin/trafficchartd.new
mv /usr/bin/trafficchartd.new /usr/bin/trafficchartd
/etc/init.d/trafficchart start
logread -e 'Go427' | tail -20
```

Zur Rückkehr:

```sh
/etc/init.d/trafficchart stop
cp /usr/bin/trafficchartd.go426.bak /usr/bin/trafficchartd
/etc/init.d/trafficchart start
```

## Erwartetes Verhalten

- Netify-Events mit `detected_application_name` gleich `0` verwenden `detected_protocol_name` als Label.
- Sind beide Werte leer oder `0`, erscheint `Unknown` beziehungsweise der normale Service-Fallback.
- Signaturkatalogeinträge mit Application-ID 0 werden ignoriert.
- Eine alte `apps.map`-Zeile mit App-Label `0` wird beim Laden als unbekannt behandelt.
- Bereits gespeicherte History-Buckets werden nicht verändert. Eine dort bereits archivierte App `0` kann deshalb bis zum Ablauf der entsprechenden History-Aufbewahrung weiterhin in historischen Ansichten auftauchen.
