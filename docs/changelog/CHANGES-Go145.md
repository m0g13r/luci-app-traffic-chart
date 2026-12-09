# Go145 – TC-Resolver-Cache und WAN-Fallback-Priorität

Basis: Go144. Beim Prüfen eines gültigen Raw-Counter-Fallback-Caches wurde
bisher nur die automatische Auswahl über `wan`, `wan6` und die Default-Route
erneut bewertet. Das Original ruft bei `C_FALLBACK=1` jedoch das vollständige
`tc_detect_wan_dev()` erneut auf. Dadurch konnte eine inzwischen aktive,
konfigurierte logische `wan_dev`-Schnittstelle übersehen werden, solange die
alte Default-Route und das alte Interface weiterhin existierten.

Änderung:

- `detectedWANDevice()` bildet jetzt die gesamte Prioritätskette aus
  `tc_detect_wan_dev()` ab: konfigurierte `wan_dev`-Schnittstelle (PPE-Port,
  globale PPE-WAN-Erkennung, `tc_dev_of`), PPE-Erkennung für `wan` und `wan6`,
  globale PPE-Erkennung, netifd-`l3_device` für `wan`/`wan6`, anschließend
  IPv4-/IPv6-Default-Route.
- Damit wird bei einem Raw-Fallback-Cache-Hit auch ein Laufzeitwechsel einer
  konfigurierten logischen Schnittstelle erkannt, ohne dass sich die UCI-Datei
  oder die Default-Route ändern muss.
- `TestTCFallbackCacheRechecksConfiguredLogicalWANBeforeDefaultRoute` baut
  diesen Übergang nach: `wan_dev='uplink'` ist zunächst inaktiv, Go fällt auf
  `eth0` zurück; danach meldet netifd `l3_device=eth1`, während `eth0` weiterhin
  existiert und Default-Route bleibt. Der Cache wird verworfen und `eth1`
  aufgelöst.
- Der Test vergleicht beide Zustände zusätzlich mit dem ausgelieferten
  `tc_detect_wan_dev()` aus `trafficchart-common`, ausgeführt unter BusyBox.

Verifikation (Go 1.23.2, BusyBox v1.37.0, Modulziel `go 1.22`):

- `go test -p 1 ./... -count=1 -timeout=240s`: PASS.
- `go vet ./...`: PASS; `gofmt`: sauber; `make verify-layout`: PASS;
  `sh -n openwrt/trafficchart`: PASS.
- Fokussierter Race-Lauf für WAN-/Cache-Regressionsfälle: PASS.
- Statische CGO-freie Linux-Cross-Builds einzeln PASS: amd64, arm64, armv7,
  mipsle/softfloat. Der gebündelte Mehrarchitektur-Lauf erreichte das äußere
  Ausführungslimit; alle vier Zielbuilds wurden danach separat erfolgreich
  abgeschlossen.

Go145 ist ein nachgewiesener Resolver-/Cache-Paritätsschritt, keine
Gesamtabnahme der funktionalen 1:1-Parität. OpenWrt-/Qualcomm-NSS-Hardwaretests,
externe vollständige Aggregator-Referenz-Seeds sowie vollständige
Kernel-/iproute2-/Qdisc-/NSS-Matrizen bleiben offen.
