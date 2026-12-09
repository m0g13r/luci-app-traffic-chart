# Go401 – ARMv7-Buildfreigabe und SACK-Typdefinitionen

Go401 korrigiert einen Compile-Blocker im SCTP-SACK-Pfad: `nativeSCTPSack`
und `nativeSCTPSackGapBlock` werden nun explizit definiert. Der SACK-Parser und
die Go400-Deferred-Reset-Auswertung verwenden damit dieselben Pakettypen.

Für den Router Netgear R7800 mit OpenWrt 24.10.6 (`ipq806x/generic`,
`arm_cortex-a15_neon-vfpv4`) wurde `trafficchartd` als statisches,
CGO-freies Linux/ARM-Binary mit `GOARCH=arm`, `GOARM=7` und Go 1.23.2
cross-kompiliert. Die gepinnte `libinjection-go`-Quelle v0.2.2 wurde aus dem
mitgelieferten lokalen Go-Proxy geladen, anhand `go.sum` verifiziert und der
bestehende SQLi-Hardening-Patch nur in einer isolierten Build-Kopie angewandt.

Der Quellstand ist weiterhin Go401 / OpenWrt-Paketversion 401. Ein vollständiger
OpenWrt-24.10.6-SDK-/IPK-Build ist in dieser Umgebung nicht erfolgt. Das
bereitgestellte ARM-Binary ist für einen nicht-invasiven Router-Konfigurationstest
(`--check-config`) vorgesehen; es ersetzt weder `/usr/bin/trafficchartd` noch
den laufenden procd-Dienst. Ein Live-Capture-/Dauerbetrieb ist noch nicht
freigegeben.
