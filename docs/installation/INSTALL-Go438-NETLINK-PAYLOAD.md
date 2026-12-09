# Go438 – Installation / Upgrade

## Ziel

Netgear R7800, OpenWrt 24.10.6, `ipq806x/generic`, Cortex-A15. Paketversion 438.

## ARMv7-Cross-Build

```sh
cd go
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 \
  go build -trimpath -ldflags='-s -w' \
  -o ../bin/trafficchartd-go438-armv7 ./cmd/trafficchartd
```

Der ARMv7-Build belegt die Compiler-/ABI-Zielauswahl, ersetzt aber weder den
Build mit dem tatsächlichen OpenWrt-24.10.6-SDK noch einen Installationstest auf
dem Router. Vor dem Austausch auf dem Router eine Sicherung der bestehenden
Konfiguration und des Binaries anlegen. Paket-/Routerabnahme separat durchführen.

## Änderungen am Laufzeitformat

Keine. Die kanonische Payload-Ablage ist intern; persistierte Dateien, Map-
Formate, öffentliche `Flow`-Felder und DPI-Erkennungsregeln ändern sich nicht.
