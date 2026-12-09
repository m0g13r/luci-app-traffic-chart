# Paritätsmatrix Go336 – sechs Industrie-/Automatisierungsprotokolle

| Funktion | Go336-Stand | Grenze / Nachweis |
|---|---|---|
| CAN | Portiert | TCP/UDP, 10-Byte-Header, `ISO11898`; ungültige Version setzt `NDPI_MALFORMED_PACKET`, klassifiziert aber weiterhin |
| CIP | Portiert | UDP/2222 an beiden Endpunkten, 12–63 Byte, Item-Längen bis Payload-Ende; `u_int8_t`-Offset-Wrap (Modulo 256) aus nDPI bleibt erhalten |
| KNXnet/IP | Portiert | TCP/UDP, `06 10`, erlaubte Service-ID-Familien, exakte Länge und nDPI-TCP-Folgemeldungscheck |
| PROFINET/IO | Portiert | UDP-DCE/RPC-UUID, Master RPC; kein TCP-PROFINET-Dissector in nDPI 4.14 |
| EtherNet/IP | Portiert | TCP/44818, Mindestgröße 24, little-endian Encapsulation-Länge |
| SOME/IP | Portiert | TCP/UDP, Mindestgröße 16, Headerlänge, Version, Nachrichtentyp, Return-Code und Magic-Cookie-Sonderfall |
| Netify-Protokoll-IDs | Portiert | CAN 330, CIP 339, KNXnet/IP 384, PROFINET 362, EtherNet/IP 270, SOME/IP 229 |
| Netify-Master-IDs | Portiert | eigene Master-IDs außer PROFINET: Netify RPC 127 |
| nDPI-Detector-IDs | Portiert | CAN 352, CIP 393, KNXnet/IP 410, PROFINET 371, EtherNet/IP 278, SOME/IP 229 |
| Reverse-Mapping / Policy | Portiert | alle sechs Apps; Reverse-Map sowie textuelle und numerische Include-/Exclude-Selektoren getestet |
| CAN-Risikobit | Portiert | Versionbyte ungleich `0x01` setzt `NDPI_MALFORMED_PACKET`, Protokoll bleibt erkannt |
| BPF IPv4/IPv6 | Erweitert | TCP: 3671/44818/34962–34964; UDP: 2222/3671/30490/34962–34964 |
| CAN-Capture | Eingeschränkt | Kein dedizierter Standardport; BPF erfasst nur anderweitig freigegebene oder explizit ergänzte Ports |
| SOME/IP-Capture | Eingeschränkt | UDP/30490 als SD-Kandidat; dynamische anwendungsspezifische Ports werden nicht pauschal geöffnet |
| CIP-BPF gegenüber Dissector | Absichtlich weiter | Portfilter akzeptiert einen Endpunkt auf 2222; Dissector fordert Source und Destination exakt 2222 |
| Stream-Reassembly | Nicht ergänzt | Diese neuen Regeln bleiben payload-/paketbasiert; KNX-Folgemeldung nur im selben TCP-Payload |
| Metadaten / Risiko | Teilweise | CAN-Malformed-Packet-Risiko; keine weiteren Protokollmetadaten oder Session-Risiko-Parser portiert |
| Netify-Agent-v5.2.0-Gesamtparität | Offen | Aktueller Protokollkatalog für IDs geprüft; vollständige Adapter-/Plugin-/Flowexport-Parität nicht belegt |
| Vollständige nDPI-/Netify-Parität | Offen | Weitere Dissectoren, Metadaten, Risiken, Give-up-/Extra-Packet-Callbacks und Agentpfade fehlen |
| Verifikation | Fokussiert | Go336-Tests, DPI-/Netify-/BPF-Regression, Testkompilierung, Build und Vet bestanden; unselektierte Testsuite lief ins Zeitlimit |
| OpenWrt | Unverändert | Paketversion `317`; SDK-/IPK-Build und Routertest nicht durchgeführt |

Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist nicht erreicht.
