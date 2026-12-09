# Go238 – NSS/SQM-Stop: nft-Fehler wie im Shell-Original unterdrücken

## Gefundene Shell-Abweichung

Das unveränderte `nss-trafficchart.qos` führt in `sqm_stop()` folgenden
Befehl aus:

```sh
nft delete table inet qos_custom 2>/dev/null
```

Der Fehlerstatus wird ignoriert und stderr wird ausdrücklich verworfen. Das ist
insbesondere beim normalen Stop relevant, wenn die Tabelle bereits fehlt.
`runNSSQoSStop()` gab den Fehler der nativen Go-NFT-Löschoperation zuvor
zusätzlich auf stderr aus. Dadurch war der Stop zwar erfolgreich, aber nicht
beobachtbar identisch zum Shell-Original.

## Korrektur

`runNSSQoSStop()` ignoriert den Rückgabefehler von `ops.deleteTable()` jetzt
ohne zusätzliche Diagnose. Die nachfolgenden IFB-Link-Down-/Delete-Schritte
werden unverändert ausgeführt; `sqm_stop()` behält weiterhin den Erfolgstatus.
Fehler der qdisc- und IFB-Operationen werden nicht verändert.

## Differential- und Regressionstest

`TestNSSQoSStopSuppressesNFTDeleteFailureLikeShippedShell` führt den exakten
Shell-Stop-Befehl unter BusyBox-ash mit einem `nft`-Stub aus, der stderr
beschreibt und Exitstatus 1 liefert. Der Shell-Aufruf bleibt still und setzt
die nächste Anweisung fort. Dieselbe Fehlerbedingung wird danach in
`runNSSQoSStop()` injiziert; Go muss ebenfalls stderr-frei weiterlaufen und
Erfolg zurückgeben.

## Verifikation Go238

- Neue Regression und bestehender Kernel-5.10-/Stop-Cleanup-Test: PASS.
- Neue Stop-Regression plus bestehender Kernel-5.10-/Stop-Cleanup-Test mit `-race`: PASS.
- Gesamte normale Suite `go test -json ./... -count=1 -timeout=360s`: PASS, Exitcode 0; `internal/traffic` 160,296 s; 2.602 PASS-Ereignisse und 5 explizite Skips im JSON-Protokoll.

Vollständiger Race-Gesamtlauf sowie reale OpenWrt-/NSS-/PPE-Hardwareabnahme
bleiben offen. Go238 belegt nur den beschriebenen Stop-Fehlerpfad und keine
vollständige funktionale 1:1-Systemparität.
