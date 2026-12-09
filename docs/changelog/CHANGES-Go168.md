# Go168 – `tc_resolve_cached()`-Cachelebenszyklus nach AWK

Go168 korrigiert die Resolver-Cache-Invalidierung in `go/internal/traffic/tc.go`.
Go167 hat den `TopologyID`-Fingerprint bei jedem Poll als zusaetzliche
Cache-Validierung verwendet. Dadurch konnten Aenderungen an Default-Routen,
IP-Adressen, Qdiscs, Filtern, Klassen oder Devlink-State eine sofortige
Neuauswahl der WAN-/IFB-Geraete ausloesen, obwohl das unveraenderte
`trafficchart-common::tc_resolve_cached()` diese Merkmale nicht prueft.

Die Referenz haelt die Aufloesung bis zum Ablauf ihres TTL-Caches fest und
invalidiert vorzeitig ausschliesslich bei diesen Bedingungen:

- ein konfiguriertes File aus `TC_CFG_FILES` (standardmaessig
  `/etc/config/trafficchart`) ist neuer als der Cache;
- eines der gecachten `RX_DEVS`, `TX_DEVS`, `RX_RAW` oder `IFACE_LIST`-Geraete
  existiert nicht mehr;
- `TC_FALLBACK=1` und `tc_detect_wan_dev()` liefert nicht mehr exakt das
  gecachte einzelne WAN.

Die TTL bleibt 60 Sekunden fuer Shaper-Topologien, 10 Sekunden sobald
`RX_RAW` benutzt wird und 5 Sekunden fuer eine unaufgeloeste Topologie. Ein
Qdisc-/Redirect-Wechsel, eine IP-Adressaenderung, ein geaenderter Ifindex oder
ein Default-Route-Wechsel bei einer Nicht-Fallback-Topologie erzwingt daher
keine sofortige Neuaufloesung. Diese Aenderungen werden nach derselben TTL-
oder expliziten Invalidierungsbedingung sichtbar wie im Shell-Original.

`TopologyID` bleibt als Diagnoseidentitaet einer neu aufgebauten Aufloesung
bestehen. Er wird nicht als Cache-Invalidator verwendet; der Aggregator behaelt
weiterhin die AWK-Counter-Decrease-Regel fuer neue Countergenerationen.

Regressionen:

- `TestTCResolutionCacheWaitsForTTLOnAddressAndIfindexChanges` prueft, dass
  Adress- und Ifindex-Aenderungen bei noch vorhandenem Interface die 10-s-
  Raw-RX-Cachefrist nicht umgehen.
- `TestTCResolutionCacheKeepsQdiscAndRedirectChangesUntilTTL` prueft, dass ein
  neu angelegter IFB und geaenderter Redirect innerhalb der 60-s-Frist noch
  nicht uebernommen werden, danach aber schon.
- `TestTCResolutionCacheInvalidatesWhenConfigFileIsNewer` prueft die
  vorzeitige Invalidierung durch eine neuere Konfigurationsdatei.
- `TestTCResolutionCacheInvalidatesImmediatelyOnDefaultWANFailover` und die
  BusyBox-ubus-Fallbacktests sichern die explizite Raw-Fallback-Neuermittlung.
- `TestTCResolveCacheTTLMatchesShippedBusyBoxShell` fuehrt die echte
  `tc_resolve_cached()`-Funktion aus `trafficchart-common` unter BusyBox aus.
  Die Sequenz prueft Cache-Hit trotz Qdisc-Wechsel und sofortige Neuaufloesung
  nach einem neueren Config-File.

## Verifikation

Bestanden:

- fokussierte TC-Resolver-/Sample-/History-/Wi-Fi-/Reset-/Link-Testgruppe;
- derselbe fokussierte Race-Testfilter;
- BusyBox-Shell-Differentialtest fuer `tc_resolve_cached()`;
- `go test -run '^$' ./...` (projektweiter Test-Compile);
- `go test ./cmd/trafficchartd -count=1`;
- `go vet ./...`;
- `make verify-layout` und `sh -n ../openwrt/trafficchart`;
- statische Linux-Builds fuer amd64, arm64 und armv7.

Nicht abgeschlossen: `go test -short -p 1 ./... -count=1` ueberschritt das
aeussere Ausfuehrungslimit. Reale OpenWrt-/NSS-/SQM-Hardwaretests fehlen.
Go168 belegt nicht die vollstaendige funktionale 1:1-Paritaet des Gesamtsystems.
