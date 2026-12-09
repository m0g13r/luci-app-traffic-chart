# Paritätsmatrix Go331 – NATS, AMQP und Cassandra

| Funktion | Go331-Stand | Grenze / Nachweis |
|---|---|---|
| NATS | Teilweise portiert | nDPI-4.14 Kommandopräfix plus CRLF im selben TCP-Payload; IRC-PING mit Argument und nacktes PING/PONG auf TCP/6379 wegen vorhandener Signaturkollision ausgeschlossen; keine mehrpaketige Zeilen-Reassembly |
| AMQP | Teilweise portiert | nDPI-4.14 11-Byte-Method-Frame-Header, Typ-/Längen-/Class-/Method-Grenzen; kein Initial-Protocol-Header-/Frame-Stream-State |
| Cassandra CQL | Teilweise portiert | CQL_VERSION-STARTUP-Marker, acht Payload-Pakete und maximal zwei je Richtung; fester Internode-Marker wird vorher geprüft; kein vollständiger CQL-Decoder |
| Cassandra Internode | Teilweise portiert | 19-Byte-Paket mit Magic `0xCA552DFA`; keine Internode-PDU-Decodierung |
| Netify-/nDPI-ID-Trennung | Portiert | NATS 281/68, AMQP 192/192, Cassandra 266/264; Master-IDs separat geführt |
| Policy-Selektoren | Portiert | Text- und numerische Netify-ID, Reverse-Mapping auf die nDPI-Detector-ID |
| Linux-BPF | Portiert | TCP 4222, 5672, 7000, 7001 und 9042 in IPv4/IPv6-Kandidatenfilter aufgenommen |
| Allgemeine TCP-Reassembly | Offen | Für diese drei Dissectoren keine neue Reassembly ergänzt |
| Vollständige nDPI-/Netify-Parität | Offen | Weitere Dissectoren, Metadaten, Risiken, Give-up-/Pluginverhalten fehlen |
| Verifikation | Nativ regressionsgetestet | Go331 Parser-/Flow-/ID-/Policy-/BPF-Tests und breitere native DPI-/Netify-/BPF-Regression bestanden; alle Pakete testkompiliert, Build und Vet bestanden |
| OpenWrt | Unverändert | Paketversion `317`; SDK-/IPK- und Routertest nicht durchgeführt |

Vollständige nDPI-4.14- oder Netify-Agent-v5.2-Parität ist nicht erreicht.
