# Paritätsmatrix Go327 – nDPI `non_tcp_udp`-Protokollfamilie

| Funktion | Go327-Stand | Grenze / Nachweis |
|---|---|---|
| ICMPv4 / ICMPv6 | Portiert | IP-Protokoll-Dispatch und nDPI-4.14 Typ-/Code-/Längenprüfungen; ICMPv4 Checksumme bei Payload > 8 Byte |
| IPsec ESP / AH | Portiert | Beide IP-Protokollnummern auf Netify `IPSEC`; keine Entschlüsselung |
| GRE / IP-in-IP | Portiert | Äußeres IP-Protokoll wird gelabelt; keine rekursive Tunnel-Decodierung |
| IGMP / EGP / OSPF | Portiert | Dispatch nach IP-Protokollfeld |
| SCTP | Teilweise | IP-Dispatch; Common-Header-Ports für Tuple-Korrelation; keine SCTP-Chunk-/Stream-Reassembly |
| PGM / PIM / VRRP | Portiert | Dispatch nach IP-Protokollfeld |
| Netify-/nDPI-ID-Trennung | Portiert | PGM 298->296 und PIM 299->297; übrige IDs dieser Gruppe numerisch gleich |
| Protocol Policy | Portiert | Text- und numerische Selektoren; Netify-ID wird vor Policy-Prüfung in nDPI-Detector-ID übersetzt |
| `dpi.map` | Portiert | Beide Richtungen; IP-only-Labels mit Ports 0; SCTP mit extrahierten Ports |
| IPv4-/IPv6-Capturefilter | Portiert | BPF-Regressionen für alle 13 IP-Protokolle in beiden IP-Versionen |
| IPv4-Fragmente | Teilweise | Bestehender begrenzter IP-Reassembler; gezielter Fragmentfilter-Test |
| IPv6-Erweiterungsheader | Teilweise | Übergabe an Go-Parser; AH wird als IPSEC-Signal bewahrt |
| ICMP-Risiken | Teilweise | `NDPI_MALFORMED_PACKET`; keine ICMPv6-Checksumme/Pseudoheader-Prüfung |
| Tunnel-Innenanalyse | Offen | Kein ESP/AH-Decrypt, keine rekursive GRE-/IP-in-IP-Analyse |
| Vollständige nDPI-/Netify-Parität | Offen | Weitere Dissectoren, Risiko- und Metadatenfelder bleiben offen |
| Verifikation | Fokussiert | Native DPI-/Policy-/Capture-/Parser-Regressionen, Testkompilierung, Build und Vet |
| OpenWrt | Unverändert | Paketversion `317`; echter SDK-/IPK- und Routertest nicht durchgeführt |

Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist nicht erreicht.
