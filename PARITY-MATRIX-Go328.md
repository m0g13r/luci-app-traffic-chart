# Paritätsmatrix Go328 – vierzehn nDPI-4.14-TCP-/UDP-Dissectoren

| Funktion | Go328-Stand | Grenze / Nachweis |
|---|---|---|
| BGP | Portiert | TCP/179, Marker, Typbyte, Längenfeld |
| BFD | Portiert | UDP/3784 Control und UDP/3785 Echo |
| PTPv2 | Portiert | UDP/319 oder 320, Version und Mindestlänge |
| RTPS | Portiert | UDP `RTPS`/`RTPX`, Version 2.0–2.5 |
| DICOM | Teilweise | IPv4-TCP-A-ASSOCIATE; keine IPv6-Klassifizierung |
| OPC UA | Portiert | Sieben nDPI-4.14-MessageChunk-Präfixe |
| OpenFlow | Portiert | TCP-Version-/Typ-/Längenprädikat |
| Apache Kafka | Teilweise | TCP-Request mit Frame-/API-/Client-ID-Prüfung; keine Response-only-Erkennung |
| STOMP | Teilweise | `STOMP`-Request und richtungsgebundenes `CONNECTED`; Midstream ohne SYN/Request eingeschränkt |
| PFCP | Portiert | UDP/8805, Version, Nachrichtentyp und Länge |
| DLEP | Portiert | TCP/854 und generisches UDP-Präfix gemäß Dissector |
| S7comm / S7commPlus | Portiert | TPKT und S7-Magic-/Header-Prüfung auf TCP/102 |
| ANSI C12.22 | Portiert | TCP-/UDP-PDU-Prädikat |
| Netify-/nDPI-ID-Trennung | Portiert | Alle 14 Paare separat abgebildet; Reverse-Mapping und Policy-Selektoren getestet |
| Linux-BPF | Teilweise | Standard-Serviceports für IPv4/IPv6; kein beliebiger TCP-/UDP-Portdurchsatz |
| TCP-Stream-Reassembly | Offen | Keine neue allgemeine Reassembly für diese Dissectoren |
| Vollständige nDPI-/Netify-Parität | Offen | Weitere Dissectoren, Metadaten, Risiken, Give-up und Plugins fehlen |
| Verifikation | Fokussiert | `TestNativeDPI`-/`TestNetify`-Regressionen, Testkompilierung, Build und Vet |
| OpenWrt | Unverändert | Paketversion `317`; SDK-/IPK- und Routertest nicht durchgeführt |

Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist nicht erreicht.
