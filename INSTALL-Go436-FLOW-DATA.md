# Go436 – Build, Prüfung und Installation

Go436 ändert die interne Capture-MAC-Datenhaltung. Persistierte Map-Formate,
DPI-Regeln und die Aggregator-Schnittstellen bleiben kompatibel.

## Lokale Prüfung

```sh
cd go
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go build ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go vet ./...
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off go test ./internal/traffic -count=1 -timeout=20m -parallel=4
```

## ARMv7-Cross-Binary

Das lokal erzeugte Cross-Binary liegt unter `bin/trafficchartd-go436-armv7`; die Prüfsumme steht daneben in `bin/trafficchartd-go436-armv7.sha256`. Es ist für Linux ARMv7 (`GOARM=7`) gebaut. Vor Installation auf dem R7800 muss es mit dem tatsächlich eingesetzten SDK/IPK und der dortigen Firmware ABI abgeglichen werden.

## OpenWrt SDK

Mit einem SDK, das zur Firmware und zum Zielprofil passt:

```sh
./openwrt/build-sdk.sh /path/to/extracted-openwrt-sdk
```

Der SDK-Build muss mit der OpenWrt-Toolchain für R7800 (`ipq806x/generic`,
`arm_cortex-a15_neon-vfpv4`) erfolgen. Ein SDK-/Paket-Mock ist kein Ersatz für
einen echten IPK-Build.

## Router-Installation

Das IPK erst nach erfolgreichem SDK-Build auf einem gesicherten R7800-Testgerät
mit passender OpenWrt-Firmware installieren. Vor dem Austausch des laufenden
procd-Dienstes Konfiguration und vorhandene Paketversion sichern. Danach
Dienststatus, Capture-Start, App-/Protokollerkennung und Log-Ausgabe prüfen.
Dieser Workspace enthält keinen verbundenen Router-Zugang; er führt die
Installation nicht remote aus.
