# Fix Go418: BPF-Filter zu gross fuer net.core.optmem_max (ENOMEM -> IP-only-Fallback -> ~doppelte CPU-Last)

## Ursache (gemessen)
Der optimierte Capture-Filter hatte 1995 BPF-Instruktionen = 15960 Byte (mit 256 dynamischen UDP-Ports: 4043 = 32344 Byte).
Der Kernel belastet angehaengte Socket-Filter gegen net.core.optmem_max; auf 32-Bit-Kernels (ARMv7, z. B. R7800) sind das
standardmaessig nur 10240 Byte. SO_ATTACH_FILTER schlug mit ENOMEM fehl, trafficchartd fiel auf den IP-only-Filter zurueck
und reichte JEDES IP-Paket an den Go-Prozess.

## Fix im Code (capture_packet_linux.go)
1. Jeder Port kostet 1 statt 2 BPF-Instruktionen (JEQ springt auf ein gemeinsames Accept; portMatchesCompact).
2. IPv4 und IPv6 teilen sich dieselben TCP-/UDP-Port-Bloecke (Transport-Offset im Index-Register X:
   IPv4 = IHL*4 per LDX MSH, IPv6 = 40 per LDX IMM). Die Port-Listen stehen nur noch einmal im Programm.
3. Die Meldung beim Fallback nennt jetzt net.core.optmem_max und dessen aktuellen Wert.

Ergebnis: 650 Instruktionen = 5200 Byte (vorher 15960); mit 256 dynamischen UDP-Ports 1164 = 9312 Byte (vorher 32344).
Der Filter passt damit unter den 32-Bit-Standard von 10240 Byte, auch ohne erhoehtes optmem_max.

## Verhalten unveraendert
Gleiche zugelassene Ports, gleiche Fragment-/Protokoll-/IPv6-Erweiterungsheader-Logik. Verifiziert durch einen Vergleich des
alten gegen den neuen Filter mit 1.200.000 zufaelligen Paketen (IPv4/IPv6, TCP/UDP/andere Protokolle, Fragmente, abgeschnittene
Pakete, mit und ohne dynamische UDP-Ports): alle Entscheidungen identisch. Der vorhandene CPU-Guard-Test (heisse QUIC-/HTTPS-
Pfade <= 32 Schritte) besteht weiterhin.

## Neue Tests (capture_filter_size_linux_test.go)
- Filter (auch mit maximalen dynamischen UDP-Ports) <= 10240 Byte.
- IPv4 (IHL 5/6/8) und IPv6 lassen fuer alle 65536 Ports und beide Richtungen exakt dieselben Ports durch.
Die Test-BPF-Interpreter wurden um LDX|W|IMM erweitert.

## Zusaetzlich (Shell/Sysctl, aus dem vorigen Fix)
- openwrt/trafficchart.sysctl: net.core.optmem_max=65536
- openwrt/trafficchart + trafficchart.init: hebt optmem_max beim Dienststart auf >= 65536 (senkt nie).

## Binary
bin/trafficchartd-go418-filterfix-armv7 (statisch, ARMv7/EABI5). SHA-256: da489bcedeff9556639e0d6a9442802d3187c9ed5162e6b1d22598ac89e7919d
Gebaut mit Go 1.27.4 (CGO_ENABLED=0, -trimpath, -s -w); das mitgelieferte go418-Binary stammt von einer anderen Go-Version,
daher ist die Datei groesser (8,7 MB statt 7,5 MB). bin/trafficchartd-go418-armv7 bleibt unveraendert enthalten.

## Nicht geprueft
Kein Lauf auf dem echten Router und kein OpenWrt-SDK/IPK-Build. In dieser Umgebung schlagen 26 BusyBox/AWK-Paritaetstests fehl,
weil dort kein echtes BusyBox vorhanden ist (kein Bezug zu Capture/Filter); alle uebrigen Tests bestehen.
