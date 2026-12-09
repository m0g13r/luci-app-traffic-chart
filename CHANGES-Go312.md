# Go312 – DNS/TCP: SYN+Payload und parallele Verbindungen

Go312 erweitert den Ende-zu-Ende-Differentialtest fuer den DNS/TCP-Reassembler.
Der neue Test prueft zwei gleichzeitig aktive DNS/TCP-Verbindungen mit
unterschiedlichen Client-Adressen und Source-Ports. Er vergleicht die native
Wire-Verarbeitung mit dem unveraenderten BusyBox-Parser anhand der resultierenden
`dns.map`-Zeilen.

## Neue Differentialabdeckung

`TestConcurrentDNSOverTCPFlowsWithSYNPayloadMatchBusyBoxReader` laeuft fuer
IPv4 und IPv6 und prueft:

- zwei gleichzeitig aktive TCP-5-Tupel zum selben DNS-Server;
- DNS-Nutzdaten bereits im SYN-Segment (SYN+Payload);
- eine Verbindung mit segmentiertem DNS-Frame, Out-of-Order-Ende und spaeter
  eintreffendem mittleren Segment;
- identische SYN+Payload-Retransmission waehrend der unvollstaendige Stream und
  sein Reorder-Puffer bestehen bleiben muessen;
- parallel dazu eine zweite Verbindung, die ihre DNS-Transaktion unabhaengig
  abschliesst;
- dieselbe Behandlung fuer DNS-Anfragen und DNS-Antworten in Gegenrichtung;
- genau vier unabhaengige Richtungs-Streams am Ende des Fixtures.

Der Test ist ein Parser-/Reassembler-Differential mit synthetischen Paketen.
Er ersetzt keine Live-Capture-, Paketverlust-, TFO-Implementierungs- oder
Hardwaretests.

## Versionierung

Es wurde kein installierter Produktivcode geaendert. Daher bleibt die OpenWrt-
Paketversion bei `PKG_VERSION:=306`; der Quellstand traegt `VERSION=Go312`.

## Durchgefuehrte Verifikation

- `go test ./internal/traffic -run 'TestConcurrentDNSOverTCPFlowsWithSYNPayloadMatchBusyBoxReader|TestNativeDNSOverTCPRetransmittedSYNPreservesPartialStream|TestNativeDNSOverTCPSYNRestartFINAndRSTLifecycle|TestDNSOverTCPReassemblySeedMapMatchesShippedBusyBoxReader|TestDNSOverTCPSeedMapMatchesShippedTrafficchartDNSUnderBusyBox' -count=1`: **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go test ./... -run '^$'`: **PASS** (Kompilierung aller Pakete und Testdateien, keine vollstaendige Testausfuehrung).
- `go/scripts/verify-openwrt-package.sh`: **PASS**.
- `go/scripts/verify-openwrt-dependencies.sh`: **PASS**.
- `go/scripts/test-openwrt-sdk-script.sh`: **PASS** (SDK-Mock; keine echten IPK-Builds).
- Vollstaendige `go test ./...`, OpenWrt-Architektur-Cross-Build-Matrix,
  Paket-Build-Mock fuer alle Host/ABI-Pfade, echter SDK/IPK-Build und
  Hardware-/Live-Capture-Tests: in Go312 nicht ausgefuehrt.
