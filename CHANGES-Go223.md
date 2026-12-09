# Go223 – PPPoE-WAN-Auflösung erhält die Shell-Priorität bei Multi-WAN

## Nachgewiesene Abweichung

`traffic-chart_original/nss-trafficchart.qos::nft_setup()` führt die PPPoE-
Shadow-Erkennung in zwei getrennten `jsonfilter`-Abfragen aus:

1. Zuerst wird nach `proto='pppoe' && device='${IFACE_RAW}'` gesucht.
2. Nur wenn diese Abfrage leer bleibt und `IFACE_RAW != IFACE` gilt, wird
   `proto='pppoe' && device='${IFACE}'` abgefragt.

Die vorherige Go-Funktion kombinierte beide Bedingungen in einem Durchlauf über
`ubus`-Array-Reihenfolge. Wenn eine andere PPPoE-Verbindung auf dem
VLAN-bereinigten Device vor dem exakten VLAN-Device stand, gewann in Go der
falsche Eintrag. Das konnte bei Multi-WAN die falsche PPPoE-Schnittstelle in
die nftables-Matchmenge aufnehmen und das MSS-Clamping auf das falsche Gerät
legen.

## Änderung

`resolveNSSPPPoEDeviceFromDump()` bildet jetzt die zwei Shell-Abfragen in
getrennter Reihenfolge ab: vollständige Suche nach `IFACE_RAW`, danach nur bei
fehlendem Treffer der Fallback auf `IFACE`. Die Auswahl hängt damit nicht mehr
von der Reihenfolge konkurrierender PPPoE-Einträge im ubus-Dump ab.

Der Regressionstest prüft nicht nur den ausgewählten Shadow-Namen, sondern
übergibt ihn auch an `nssQoSConfigFromOptions()` und `buildNSSQoSNFT()`. Die
generierte Policy muss `pppoe-wanB` enthalten und darf den früheren, aber nur
auf `eth1` passenden `pppoe-wanA`-Eintrag nicht enthalten. Ein zweiter Test
belegt den Fallback auf `IFACE`, wenn kein exakter `IFACE_RAW`-Treffer existiert.

## Verifikation dieses Quellstands

Bestanden:

- `go test ./internal/traffic -run 'TestResolveNSSPPPoEDevice|TestResolveNSSLogicalInterface|TestNSSQoS' -count=1`
- `go test ./... -run '^$' -count=1` (Kompilierung beider Testpakete; keine Laufzeittests)
- `go vet ./...`
- `CGO_ENABLED=0 go build ./...`
- statische Linux-Builds, einzeln ausgeführt: amd64, arm64, ARMv7 und MIPSLE-softfloat
- `make verify-layout`
- `make install` in ein sauberes `DESTDIR`; Binary, Init-Adapter, SQM-Adapter,
  LuCI-Assets und beide erwarteten rpcd-/Updater-Symlinks geprüft
- `busybox sh -n` und `bash -n` für die beiden OpenWrt-Shell-Adapter
- `gofmt` für die beiden geänderten Go-Dateien

Nicht als bestanden behauptet:

- Race Detector: der gezielte Race-Lauf wurde durch das äußere
  300-Sekunden-Limit beendet; dafür liegt kein Ergebnis vor.
- vollständige `go test ./...`-Laufzeitsuite
- reale OpenWrt-/Multi-WAN-/PPPoE-/NSS-/PPE-Hardwareabnahme

Go223 behebt eine konkrete PPPoE-Multi-WAN-Auswahlabweichung. Es ist keine
Behauptung vollständiger funktionaler 1:1-Parität.
