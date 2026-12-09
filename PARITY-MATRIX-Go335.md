# Paritätsmatrix Go335 – sechs Industrieprotokolle

| Funktion | Go335-Stand | Grenze / Nachweis |
|---|---|---|
| BACnet | Portiert | nDPI-4.14-UDP-Dissector; BVLC `0x81`, Funktion `<=0x0b`, exakte BVLC-Länge; BPF lässt TCP/47808 als Netify-Katalogkandidat durch, aber keine TCP-Klassifizierung |
| DNP3 | Portiert | nDPI-4.14-TCP-Dissector; mindestens 10 Byte und Startmarker `05 64`; BPF lässt UDP/20000 als IANA-Kandidat durch, aber keine UDP-Klassifizierung |
| IEC 60870-5-104 | Portiert | TCP; APDU-Start/Length-Prüfung einschließlich verketteter APDUs im selben Payload |
| IEC 62056 | Portiert | TCP/UDP; HDLC-Start-/Endmarker und CRC-16/X-25 |
| FINS | Portiert | TCP-Magic `FINS`; UDP-Headerfelder ICF/GCT/DNA/SNA/DA2/SA2 |
| HART-IP | Portiert | TCP/UDP; Version, Type-/Message-ID-Grenze und Payload-Länge |
| Netify-Protokoll-ID / Master-ID | Portiert | BACnet 318, DNP3 268, IEC104 277, IEC62056 350, FINS 344, HART-IP 347 |
| nDPI-Detector-IDs | Portiert | BACnet 334, DNP3 244, IEC104 245, IEC62056 379, FINS 362, HART-IP 72 |
| Reverse-Mapping / Policy | Portiert | alle sechs IDs mit Rückwärtszuordnung und Text-/numerischen Selektoren |
| Capturefilter IPv4/IPv6 | Erweitert | TCP: 20000/2404/4059/5094/9600/47808; UDP: 4059/47808/5094/9600/20000 |
| Transport-Stream-Reassembly | Nicht ergänzt | nDPI-Dissektoren hier paketbasiert; IEC104-Verkettung nur innerhalb eines Payloads |
| BACnet TCP | Nicht klassifiziert | aktueller Netify-Katalog dokumentiert TCP/UDP 47808; nDPI-4.14-Dissector ist nur für UDP registriert |
| DNP3 UDP | Nicht klassifiziert | IANA führt TCP/UDP 20000; nDPI-4.14-Dissector prüft nur TCP |
| FINS auf Nichtstandardport | Capture-Limit | Dissector port-agnostisch; Standard-BPF enthält den üblichen Port 9600 als Kandidat |
| Netify-Agent-v5.2-Adapter-/Pluginparität | Offen | IDs am aktuell veröffentlichten Netify-Katalog geprüft; nicht alle Agent-5.2.0-Quellpfade portiert |
| Vollständige nDPI-/Netify-Parität | Offen | weitere Dissectoren, Metadaten, Risiken, Give-up/Callbacks und Adapter-Funktionen fehlen |
| Verifikation | Fokussiert | Go335-Tests, native DPI-/Netify-/BPF-Regression, Pakettestkompilierung, Build und Vet bestanden; Vollsuite und Race nicht als bestanden ausgewiesen |
| OpenWrt | Unverändert | Paketversion `317`; SDK-/IPK- und Routertest nicht durchgeführt |

Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist nicht erreicht.
