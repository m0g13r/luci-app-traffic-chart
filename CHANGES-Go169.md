# Go169 – Qualcomm-PPE CPU-Port-Shaper: `TC_FALLBACK` und Raw-RX-Cache

Go169 korrigiert einen Zustandsunterschied in `go/internal/traffic/tc.go` fuer
Qualcomm-PPE `cpu_port_rate`. Die Shell-Referenz in
`traffic-chart_original/trafficchart-common::tc_resolve()` waehlt bei einem
Raw-RX-Fallback zunaechst das Default-WAN und setzt `TC_FALLBACK=1`, wenn auf
dem physischen WAN kein Upload-Shaper gefunden wird. Wenn anschliessend ein
aktiver PPE-CPU-Port-Download-Shaper ohne benannten Download-Shaper (`dl="-"`)
gefunden wird, setzt die Referenz im Raw-RX-Zweig ausdruecklich
`PPE_HW=1; TC_FALLBACK=0`.

Go hatte den Downloadwert bereits aus `cpu_port_rate` uebernommen, liess aber
`Fallback=true` bestehen. Das war sichtbar bei der Resolver-Cachevalidierung:
`Fallback` veranlasste Go, den Default-WAN vor Ablauf der Raw-RX-TTL bei jedem
Poll erneut zu ermitteln. Das Shell-Original haelt die PPE-Aufloesung dagegen
bis zum normalen Raw-RX-Cacheablauf (10 Sekunden), sofern keine regulaere
Invalidierungsbedingung greift.

Die Go-Aufloesung markiert diese Kombination jetzt nicht mehr als ungeschuetzten
Raw-Fallback. Downloadrate und physischer WAN-RX-Counter bleiben getrennt:
`DownloadKbit` kommt vom PPE-CPU-Port, die gemessenen RX-Bytes weiterhin vom
physischen WAN. Nach Ablauf der Cache-TTL wird die WAN-Aufloesung wie zuvor
aktualisiert.

Regression:

- `TestPPECPUPortShaperClearsRawFallbackAndKeepsCacheLikeBusyBoxAWK` extrahiert
den tatsaechlichen PPE-Override-Zweig aus der mitgelieferten
`trafficchart-common`-Datei und fuehrt ihn mit BusyBox ash aus. Der Test prueft,
  dass der Shell-Zweig `TC_FALLBACK` auf `0` setzt.
- Derselbe Test baut einen isolierten Devlink-/Sysfs-Fall auf, bei dem der
  PPE-CPU-Port direkt aufloesbar ist, aber `findPPEWAN()` den Port mangels
  skb-priority-Filter nicht entdeckt. Ein Default-WAN-Wechsel nach vier
  Sekunden bleibt bis zum Ablauf der 10-Sekunden-Raw-RX-TTL unsichtbar; nach
  elf Sekunden wird das neue WAN aufgeloest.

## Verifikation

Bestanden:

- `go test ./internal/traffic -run 'Test(PPECPUPortShaperClearsRawFallbackAndKeepsCacheLikeBusyBoxAWK|TCResolve|TCResolution|TCFallback|TCResolver|TC.*Cache|History.*Reset|AdaptiveRateSync|WiFiStation|LinkAccounting)' -count=1`;
- `go test -race ./internal/traffic -run '^TestPPECPUPortShaperClearsRawFallbackAndKeepsCacheLikeBusyBoxAWK$' -count=1`;
- `go test ./cmd/trafficchartd -count=1`;
- `go test -run '^$' ./...` (projektweiter Test-Compile);
- `go vet ./...`;
- `make verify-layout` und `sh -n ../openwrt/trafficchart`;
- statische Linux-Builds fuer amd64, arm64 und armv7.

Nicht abgeschlossen:

- Der breitere fokussierte Race-Testfilter ueberschritt das aeussere
  Ausfuehrungslimit; nur der neue PPE-Regressionstest wurde separat mit `-race`
  erfolgreich ausgefuehrt.
- Die vollstaendige `go test -short -p 1 ./...`-Suite und reale
  OpenWrt-/Qualcomm-PPE-/NSS-Hardwaretests wurden nicht abgeschlossen.

Go169 belegt diese konkrete PPE-Fallback-/Cache-Paritaet, nicht die vollstaendige
funktionale 1:1-Paritaet des Gesamtsystems.
