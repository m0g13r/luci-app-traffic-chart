# Go350 – Capture auf konfigurierte Interfaces begrenzen

Der native AF_PACKET-Capture verwendet bei mehreren `dns_iface`-Eintraegen wie
das Shell-Original ein gemeinsames `any`-Device. Er wertet jetzt den vom Kernel
gelieferten `sll_ifindex` aus, ordnet Pakete dem tatsaechlichen Interface zu und
verwirft Pakete von nicht konfigurierten Interfaces. Bei `dns_iface=any` bleiben
alle Interfaces zugelassen. Dadurch stimmen Fragment-Reassembly-Schluessel und
DNS-/SNI-Beobachtungen mit dem Interface-Filter des tcpdump-/AWK-Pfads ueberein.

Der Socket aktiviert ausserdem `SO_TIMESTAMPNS` und uebergibt den Kernel-
Paketzeitstempel an DNS-/SNI-Verarbeitung. Falls der Kernel diese Option nicht
unterstuetzt, wird die bisherige Empfangszeit verwendet und der Fallback
protokolliert.

## Verifikation

Bestanden:

- `go test ./internal/traffic -run 'TestNativeCaptureSourceInterface|TestPacketSocketTimestamp|TestNativeCaptureMatchesLegacyFullSNIFilter|TestNativeCaptureAppliesFilterFullOnlyToSNI' -count=1 -timeout=120s`
- `go test ./... -run '^$'`

Die Regressionen decken konfigurierte, nicht konfigurierte, explizit
unbeschraenkte und direkt gebundene Interfaces sowie die Dekodierung des
Kernelzeitstempels ab. Ein Live-Capture und OpenWrt-Treiberverhalten wurden
nicht getestet.
