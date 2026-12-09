# Go183 – `tc_detect_wan_dev()` behaelt `wan_dev` als ungeteiltes Argument

Der direkte BusyBox-Differentialvergleich hat eine noch offene Abweichung aus
Go134 geschlossen. `trafficchart-common::tc_detect_wan_dev()` liest den UCI-Wert
in `cfg` und reicht ihn explizit gequotet als einen Wert an
`tc_ppe_port_for_iface "$cfg"` und `tc_dev_of "$cfg"` weiter. Diese beiden
Shell-Funktionen trimmen den Wert nicht und zerlegen ihn nicht in mehrere
Namen. Ein Wert wie `" eth0 "` wird daher abgelehnt; die automatische
Default-Route-Aufloesung muss fortgesetzt werden.

Go182 trimme den Wert in `resolveDevice()` vor der Whitelist-Pruefung und
akzeptierte dadurch `eth0`, obwohl das Original `eth1` aus der Default-Route
waehlte. `runtimeInterfaceStatus()` und `ppePortForLogical()` normalisierten
den logischen Namen ebenfalls vor dem ubus-Aufruf.

## Aenderungen

- `resolveDevice()` prueft jetzt den unveraenderten Argumentstring mit der
  Shell-Whitelist vor dem Sysfs-Lookup; `strings.TrimSpace()` wurde entfernt.
- `runtimeInterfaceStatus()` reicht nur nichtleere, unveraenderte Namen aus dem
  Shell-Zeichensatz an ubus weiter; umgebende Whitespace-Zeichen werden nicht
  mehr stillschweigend entfernt.
- `ppePortForLogical()` verwirft ungueltige Originalwerte vor Sysfs-/ubus-Tests.
- `runtimeL3Device()` und die aus ubus gelesenen Device-Felder werden ohne
  Whitespace-Normalisierung validiert.

## Differentialtests

`TestDetectedWANDevicePassesConfiguredWANDevAsOneShellWord` fuehrt die echte
`tc_detect_wan_dev()`-Funktion aus `trafficchart-common` unter BusyBox `sh` aus
und vergleicht ihr Ergebnis mit Go:

1. `eth0` bleibt ein gueltiger Einzelname;
2. ` eth0 ` wird abgelehnt, die Default-Route auf `eth1` gewinnt;
3. `eth0 eth1` bleibt ein ungueltiger einzelner Argumentwert;
4. `eth0<TAB>eth1` wird nicht nachtraeglich in Namen zerlegt.

Vor dem Fix war der Fall mit fuehrenden/nachgestellten Leerzeichen rot: Go
waehlte `eth0`, das Shell-Original `eth1`. Nach dem Fix bestehen alle vier
Vergleiche. Die angrenzenden Default-Route- und `tc_resolve`-Shellworttests
bestehen ebenfalls.

## Verifikation in dieser Revision

Bestanden:

- `TestDetectedWANDevicePassesConfiguredWANDevAsOneShellWord`: 4/4;
- `TestDefaultWANMatchesShippedTCDetectWANDev`: alle 14 Fixtures;
- `TestTCResolveWANDevUsesShellWordSplitting`: alle 4 Fixtures;
- fokussierter TC-/PPE-/WAN-Testverbund;
- derselbe fokussierte Testverbund mit `-race`;
- `go test ./... -run '^$'` (alle Pakete und Tests kompilieren);
- `go vet ./...`;
- `gofmt`-Pruefung;
- `make verify-layout` und `sh -n openwrt/trafficchart`;
- statischer Linux/amd64-Build.

Nicht abgeschlossen/nicht behauptet:

- `go test ./internal/traffic -count=1` ueberschritt das aeussere
  300-Sekunden-Limit;
- keine vollstaendige Projekttestsuite und kein vollstaendiger Race-Lauf;
- arm64-/armv7-/mipsle-Cross-Builds in dieser Revision nicht ausgefuehrt;
- keine reale OpenWrt-/NSS-/PPE-Hardwareabnahme.

Go183 schliesst diesen konkreten WAN-Resolver-Differentialfall, ist aber keine
Gesamtabnahme der funktionalen 1:1-Paritaet.
