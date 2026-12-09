# Go186 – Native Capture portiert `FILTER_FULL` und Demux-Richtung

Go186 portiert den Capture-Filtervertrag aus `trafficchart-capture` in den
nativen Go-AF_PACKET-Pfad. Go185 hat auf TLS-Ports TCP-Pakete in beiden
Richtungen angenommen und alle Paketgroessen an den SNI-Parser weitergereicht.
Das Shell-Original verwendet dagegen `dst port` fuer TLS und standardmaessig
den engeren `FILTER_FULL`-Ausdruck. DNS bleibt separat fuer UDP/TCP-Port 53
in beiden Richtungen aktiv.

## Produktivcode

- `buildIPTransportFilter()` prueft TLS-Ports bei direkten IPv4-/IPv6-TCP-
  Paketen nur noch als Zielport. Quellport 53 bleibt fuer DNS-Antworten
  erlaubt; Zielport 53 bleibt fuer DNS-Anfragen erlaubt.
- `processNativeCapturedPacket()` wendet vor dem SNI-Reader `FILTER_FULL` an.
  IPv4 verwendet wie das Shell-Ausdruck `ip[2:2]` die IP-Gesamtlaenge; IPv6
  verwendet `ip6[4:2]` die IPv6-Payloadlaenge.
- Die alternative Handshake-Bedingung prueft exakt das Praefix `16 03` an
  `IHL + TCP data offset` (IPv4) bzw. `40 + offset aus ip6[52]` (IPv6). Die
  feste IPv6-Offsetsemantik bleibt bewusst erhalten.
- Der Groessenbereich bleibt strikt `> offset` und `<= offset + 600`.
- DNS wird ausserhalb der SNI-Filterentscheidung verarbeitet; DNS-over-TCP,
  DNS-over-UDP und IP-Fragment-Reassembly behalten ihren bisherigen Pfad.
- Die In-Process-Demux-Entscheidung bildet den Shell-Vertrag ab: DNS beide
  Richtungen, SNI nur TCP-Zielports aus der Original-Portliste. Die separate
  tcpdump-Text-/FIFO-Pipeline bleibt durch den nativen Paketpfad ersetzt.

## Regressionen

- BPF-Filter: TLS-Quellports werden verworfen, DNS-Quellport 53 bleibt erlaubt.
- `FILTER_FULL`: kleine TLS-Pakete werden ueber die Laengenbedingung zugelassen;
  grosse Nicht-Handshake-Anwendungsdaten werden verworfen; grosse Records mit
  `16 03` bleiben zugelassen.
- IPv4-IP-Optionen werden fuer den Handshake-Offset beruecksichtigt.
- Leere IPv4-/IPv6-TCP-Payloads testen die unterschiedlichen strikten
  Laengenvergleiche aus dem Original.
- Integration: grosse Anwendungsdaten erreichen den SNI-Reader nicht, grosse
  ClientHello-Handshakes schon, und DNS bleibt bei deaktiviertem SNI aktiv.

## Verifikation

Bestanden:
- `go test ./internal/traffic -run 'TestNativeCapture|TestCapture|TestSNIFragment|TestSNIReassemblesTCPClientHelloAndWritesMap|TestNativeDNS' -count=1`
- derselbe fokussierte Filter mit `-race`
- `go test ./... -run '^$' -count=1` (alle Pakete kompilieren)
- `go vet ./...`
- `make verify-layout`
- BusyBox-Shellsyntax fuer die unveraenderten Originaldateien `trafficchart-capture` und `trafficchart-demux`
- statische Linux-Builds amd64, arm64, armv7 und MIPSLE softfloat

Nicht bestanden/nicht abgeschlossen:
- Ein breiter Testsuchlauf `go test ./internal/traffic -run 'Capture|SNI|DNS'`
  ueberschritt das aeussere 300-Sekunden-Limit. Er wird nicht als bestanden
  gewertet.
- Die uneingeschraenkte Projekttestsuite, MIPSLE und reale OpenWrt-/NSS-/PPE-
  Hardwarevalidierung bleiben offen.

Go186 portiert damit einen weiteren produktiven Capture-Funktionspfad; es ist
keine Gesamtabnahme der funktionalen 1:1-Paritaet.
