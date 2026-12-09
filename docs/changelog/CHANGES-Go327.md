# Go327 – Native DPI: Netify/nDPI `non_tcp_udp`-Protokollfamilie

Go327 ergänzt die native Go-DPI-Pipeline um die IP-Protokoll-Dispatcher aus
Netify/nDPI. Die Portierung orientiert sich am öffentlichen nDPI-4.14
`src/lib/protocols/non_tcp_udp.c` und an der Netify-Protokoll-ID-Zuordnung in
`include/nd-protos.h`. Sie benötigt weder CGO noch `libndpi`.

## Portiert

- IP-basierte Erkennung ohne TCP-/UDP-Portannahme für:
  - ICMPv4 (IP-Protokoll 1) und ICMPv6 (58)
  - IGMP (2), IP-in-IP (4), EGP (8)
  - GRE (47), IPsec ESP (50) und AH (51)
  - OSPF (89), PIM (103), VRRP (112), PGM (113) und SCTP (132)
- Netify-Labels, IDs und nDPI-interne Detector-IDs sind getrennt geführt:

  | App | Netify-ID | nDPI-4.14-Detector-ID |
  |---|---:|---:|
  | IPSEC (ESP/AH) | 79 | 79 |
  | GRE | 80 | 80 |
  | ICMP | 81 | 81 |
  | IGMP | 82 | 82 |
  | EGP | 83 | 83 |
  | SCTP | 84 | 84 |
  | OSPF | 85 | 85 |
  | IPinIP | 86 | 86 |
  | ICMPv6 | 102 | 102 |
  | VRRP | 73 | 73 |
  | PGM | 298 | 296 |
  | PIM | 299 | 297 |

- Numeric UCI-/Environment-Protokollfilter werden über die Netify-ID in die
  nDPI-interne Detector-ID übersetzt. Die Textselektoren (z. B. `ICMP`,
  `ICMPv6`, `IPSEC`, `PGM`, `PIM`) nutzen dieselbe Registry.
- `dpi.map`-Einträge werden in beide Tuple-Richtungen geschrieben. Die
  IP-Protokolle ohne Ports verwenden Port 0; SCTP-Ports werden aus dem
  12-Byte-SCTP-Common-Header gelesen und für die Conntrack-Tuple-Zuordnung
  erhalten.
- Der Linux-BPF-Capturefilter lässt die vollständige unterstützte
  non-TCP/UDP-Protokollfamilie für IPv4 und IPv6 passieren. IPv4-Fragmente
  werden dem vorhandenen begrenzten IP-Reassembler zugeführt; IPv6-
  Erweiterungsheader werden zur Prüfung an den Go-Parser weitergereicht.
- IPv6 Authentication Header (AH, Protokoll 51) bleibt als IPSEC-Erkennungs-
  signal erhalten und wird nicht als transparenter Transport-Erweiterungs-
  header entfernt.
- ICMP-Risikoprüfungen aus nDPI 4.14:
  - ICMPv4: Mindestlänge, Typ-/Code-Grenzen und Checksumme bei Payload größer
    als dem ICMP-Header.
  - ICMPv6: Mindestlänge und Typ-/Code-Grenzen.
  - Ungültige Pakete behalten wie im nDPI-Dispatcher das IP-Protokoll-Label
    und erhalten zusätzlich `NDPI_MALFORMED_PACKET`.

## Grenzen

- Die Portierung klassifiziert das äußere IP-Protokoll. Sie entschlüsselt
  weder IPsec ESP/AH noch parst sie innere GRE-/IP-in-IP-Tunnelpakete rekursiv.
- SCTP wird auf IP-Protokoll-Ebene erkannt; SCTP-Chunk-Reassembly und
  SCTP-basierte Anwendungsdissektoren sind nicht Teil dieses Blocks.
- Für IGMP, EGP, GRE, ESP/AH, OSPF, IP-in-IP, PGM, PIM, VRRP und SCTP werden
  keine zusätzlichen payload-spezifischen Plausibilitäts-/Risikoheuristiken
  behauptet. Die nDPI-4.14-`non_tcp_udp`-Dispatchlogik vergibt hier das
  Protokoll anhand des IP-Protokollfelds.
- ICMPv6-Checksumme und IPv6-Pseudoheader-Prüfung sind nicht implementiert;
  der referenzierte nDPI-Dispatcher prüft dort Typ/Code, nicht die Checksumme.
- IPv6-Fragmente werden nur entsprechend dem bestehenden
  Fragmentierungs-/Reassembly-Pfad behandelt; dies ist keine allgemeine
  IPv6-Tunnel- oder Fragment-Parität.
- Das ist keine vollständige nDPI-4.14- oder Netify-Agent-v5.2-Portierung.

## Referenzen

- `ntop/nDPI`, Branch `4.14-stable`, `src/lib/protocols/non_tcp_udp.c` und
  `src/include/ndpi_protocol_ids.h`.
- `Open-Core-Initiative/netify-agent`, Tag `4.5.13-final`,
  `include/nd-protos.h` (Netify-ID- und Reverse-Mapping).
- `mushorg/go-dpi`, `modules/classifiers/icmp.go` (zusätzliche Go-Referenz
  für ICMPv4-/ICMPv6-Flow-Erkennung).

## Verifikation

Erfolgreich ausgeführt:

- `GOPROXY=off go test ./internal/traffic -run 'Test(NativeDPI|NetifyProtocolRegistry|NetifyNonTCPUDP|NativeCaptureBPF|ParseNetworkPacket)' -count=1`
- `GOPROXY=off go test ./internal/traffic -run '^$' -count=1` (Testkompilierung)
- `GOPROXY=off go build ./...`
- `GOPROXY=off go vet ./...`

Die vollständige Paket-/Projekttestsuite, ein echter OpenWrt-SDK-/IPK-Build
und ein Routertest sind mit diesen Prüfungen nicht bestätigt. Die OpenWrt-
Paketversion bleibt `317`.
