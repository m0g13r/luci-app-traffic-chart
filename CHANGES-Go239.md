# Go239 – NSS/SQM-Modulparameter mit BusyBox-ash-Redirect-Semantik

## Gefundene Shell-Abweichung

`sqm_prepare_script()` im unveränderten `traffic-chart_original/nss-trafficchart.qos`
führt nach dem Laden von `nss_ifb` folgenden Befehl aus:

```sh
printf '%s' "${IFACE}" > /sys/module/nss_ifb/parameters/nss_dev_name
```

Der Rückgabestatus dieses Befehls wird nicht geprüft. Schlägt das Öffnen des
Sysfs-Ziels fehl, meldet BusyBox-ash den Redirect-Fehler (`sh: can't create …`)
auf stderr, beendet `sqm_prepare_script()` aber nicht. Schlägt erst der
Schreibvorgang nach erfolgreichem Öffnen fehl, meldet das getestete BusyBox-
`printf` bei `/dev/full` keinen zusätzlichen Fehlertext und der Ablauf läuft
ebenfalls weiter. Dagegen ist das vorherige Laden des Kernelmoduls über
`insmod` ausdrücklich fatal.

Die Go-Implementierung behandelte bisher auch den Fehler beim Schreiben von
`nss_dev_name` als fatal. Damit wurde ein Start abgebrochen, den das Shell-
Original fortsetzt.

## Korrektur

`RunNSSQoSModule()` delegiert nun an `ensureNSSQoSModule()`:

- Fehler beim Laden von `nss_ifb` bleiben fatal.
- Ein Fehler beim Öffnen des Sysfs-Parameters wird mit der BusyBox-ash-
  Redirect-Diagnose auf stderr ausgegeben, aber nicht als fataler SQM-
  Vorbereitungsfehler zurückgegeben.
- Ein Fehler beim Schreiben nach erfolgreichem Öffnen bleibt ohne zusätzliche
  Diagnose und ist ebenfalls nicht fatal.
- Die nachfolgende IFB-Erstellung, nftables-Vorbereitung und Qdisc-Installation
  werden dadurch nicht vorzeitig übersprungen.

## Differential- und Regressionstests

- `TestNSSQoSModuleParameterRedirectContinuesInOriginalBusyBoxShell` führt den
  Original-`printf`-Redirect aus `sqm_prepare_script()` mit einem absichtlich
  ungültigen Ziel unter BusyBox `sh` aus und fixiert sowohl `sh: can't create`
  als auch die anschließende Fortsetzung.
- `TestNSSQoSModuleDeviceParameterWriteIsBestEffortLikeShell` prüft Go mit
  einem injizierten `EISDIR`-Öffnungsfehler und vergleicht die Diagnose.
- `TestNSSQoSModuleParameterWriteAfterOpenIsSilentLikeBusyBoxPrintf` vergleicht
  den `/dev/full`-Schreibfehler mit BusyBox-`printf`.
- `TestNSSQoSModuleLoadFailureRemainsFatal` stellt sicher, dass ein fehlendes
  bzw. nicht ladbares Kernelmodul weiterhin den Start abbricht.

## Verifikation Go239

- Neue NSS-Modul-Redirect-Regressionsgruppe: PASS.
- Gesamte `TestNSS(QoS|Module)`-Gruppe mit `-race`: PASS.
- Vollständige normale Suite `go test -json ./... -count=1 -timeout=360s`:
  PASS, Exitcode 0; `internal/traffic` 172,651 s; 2.606 PASS-Ereignisse und
  5 explizite Skips; keine fehlgeschlagenen Tests.
- `go vet ./...`, `go build ./...`, Testkompilierung aller Pakete und gofmt:
  PASS.
- OpenWrt-Layout, Shell-/LuCI-JavaScript-Syntax und vollständiges
  `DESTDIR`-Install-Staging: PASS.
- Statische CGO-freie Cross-Builds: amd64, arm64, armv7 und MIPSLE-softfloat:
  PASS.

Ein vollständiger Race-Lauf und reale OpenWrt-/Qualcomm-NSS-/PPE-Hardwaretests
wurden nicht durchgeführt. Go239 belegt die beschriebene SQM-Modulparameter-
Abweichung, aber keine vollständige funktionale Systemparität.
