# Go162 – gecachtes `epoch_now` fuer DNS, SNI und RDNS

Go162 setzt den in Go161 portierten `wall_refresh()`-Cache auch fuer die
Map- und Labelpfade des Aggregators ein. Das AWK-Original berechnet am Anfang
eines jeden aeusseren Polls genau einen Wert:

```awk
epoch_now = wall_ok ? wall_ep(t0) : 0
```

Derselbe Wert wird danach beim Laden der DNS-, SNI- und RDNS-Maps sowie bei
den Ablaufpruefungen waehrend der Flow-Label-Aufloesung verwendet. Ein noch
nicht vertrauenswuerdiger Wall-Clock-Zustand ergibt `epoch_now == 0`; damit
werden TTLs nicht anhand einer unplausiblen Systemuhr vorzeitig verworfen.

## Portierte Semantik

- `Aggregator.CachedEpochNow(uptimeCS)` bildet `wall_ep(t0)` aus der zuletzt
  gecachten Uptime-/Wanduhr-Beziehung. Es loest selbst keinen Refresh aus:
  `wall_refresh()` laeuft wie im Original am Ende des vorherigen Polls in
  `hist_tick()`. Der naechste Poll verwendet den zuletzt bekannten Offset.
- `cmd/trafficchartd/main.go` liest die Uptime-Centisekunden zu Poll-Beginn
  und berechnet daraus `epochNow` vor dem Refresh der Helper und vor dem
  Conntrack-Dump. Bei ungueltiger Uptime oder `wall_ok == false` wird Null
  weitergegeben.
- `PollWithWiFiAtEpoch()` und `PollIncompleteAtEpoch()` reichen exakt diesen
  Poll-Wert an `loadDNSMapsAtEpoch()`, `loadSNIMapAtEpoch()`,
  `loadSNIGlobalAtEpoch()` und `loadRDNSAtEpoch()` weiter. Der Pfad bei
  fehlgeschlagenem Conntrack-Read verwendet dieselbe Zeitbasis wie ein
  vollstaendiger Poll.
- DNS-Lookup (`resolveDNS()`/`dnsFind()`), SNI-Lookup (`resolveSNI()` und
  `lookupFlowSNI()`) sowie `resolveLabels()` verwenden waehrend eines Polls
  denselben `epochNow`-Wert. Das gilt auch dann, wenn `time.Now()` absichtlich
  eine andere oder gerade rueckwaerts gesprungene Zeit liefern wuerde.
- Die bisherigen `PollWithWiFi()`, `PollIncomplete()` sowie die direkten
  Map-Reader behalten ihre bisherigen Signaturen. Ausserhalb eines expliziten
  Poll-Epochenkontexts verwenden sie wie bisher den uebergebenen Zeitwert.
  Der temporaere Poll-Override wird nach jedem Poll auch bei vorzeitigem
  Abbruch/Panic wiederhergestellt.
- DNS-Live-/Retain-TTLs, SNI-Ablaufwerte und RDNS-Map-Ablauf beim Lesen
  erhalten damit dieselbe `epoch_now`-Basis wie das AWK-Original. Die
  version-markerbedingte Reload-Semantik bleibt unveraendert.

## Neue Regressionen

`poll_epoch_parity_test.go` prueft:

- Vollstaendiger Poll und `PollIncompleteAtEpoch()` verwenden dieselbe
  explizite Poll-Epoche fuer DNS-, SNI- und RDNS-Map-Reader.
- Eine absichtlich rueckwaerts liegende `time.Time` darf einen abgelaufenen
  DNS-/SNI-/RDNS-Eintrag nicht wiederbeleben, wenn `epochNow` bereits weiter
  ist.
- `epochNow == 0` behaelt Map-Eintraege bei, anstatt sie anhand einer nicht
  vertrauenswuerdigen Host-Uhr ablaufen zu lassen.
- `resolveDNS()`, `resolveSNI()` und `resolveLabels()` verwenden die
  Poll-Epoche auch bei Flow-Lookups; SNI-Prioritaet ueber DNS bleibt erhalten.
- `CachedEpochNow()` verwendet ausschliesslich den letzten Wall-Refresh und
  bildet die AWK-Rundung auf ganze Sekunden nach.

## Verifikation

Bestanden:

- neue Poll-Epochen-Regressionen;
- DNS-/SNI-/RDNS-Map-Reader- und TTL-Regressionen;
- History-`wall_refresh()`-, Startup- und Bucket-Tests aus Go161;
- Proxy-Warm-up-/Redirect-Regressionen aus Go160;
- BusyBox-Differentialtests fuer DNS-Seeds, SNI-/DNS-Prioritaeten,
  IPv6-IID-Mehrdeutigkeit und IPv4-mapped IPv6 (einzeln ausgefuehrt);
- fokussierte Race-Suite fuer Poll-Epoche, History und Proxy;
- `go test ./cmd/trafficchartd -count=1` und `go vet ./...`;
- `make verify-layout` und `sh -n ../openwrt/trafficchart`;
- statische Linux-Cross-Builds fuer amd64 und arm64.

Nicht abgeschlossen: Der kombinierte grosse `internal/traffic`-Testfilter
ueberschritt das aeussere Ausfuehrungslimit. Die vollstaendige
`internal/traffic`-Paketsuite und `go test ./...` werden daher nicht als
bestanden ausgewiesen. Keine realen OpenWrt-/Qualcomm-NSS-Hardwaretests.

## Noch offene Paritaet

Go162 schliesst die konkrete Luecke zwischen `wall_refresh()` und dem
Poll-`epoch_now` fuer die DNS-/SNI-/RDNS-Map- und Flow-Labelpfade. Das ist
keine vollstaendige funktionale 1:1-Abnahme: weitere nicht vollstaendig
seed-abgedeckte Aggregator-/TC-/Wi-Fi-/`ATTR_*`-Sequenzen, externe
Referenzfolgen, Scheduling-/Dateisystem-Randfaelle und reale Zielhardware
muessen weiterhin getrennt verifiziert werden.
