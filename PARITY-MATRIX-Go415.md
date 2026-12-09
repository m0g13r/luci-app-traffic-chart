# DPI-/Upstream-Paritätsmatrix – Go415

Stand: 4. Dezember 2026.

| Bereich | Go415-Stand | nDPI 6.0 / Netify Agent v5 | Noch offen |
|---|---|---|---|
| AF_PACKET All-Port-Capture | Go414-Fix durch Capture, DPI, persistentes SNI und QUIC-Flow-Zuordnung | Upstream-Capture mit eigenem Dissector-Selector | Privilegierter Live-Mitschnitt auf Zielrouter |
| TCP/UDP Basisprotokolle | Umfangreiche ausgewählte native Go-Dissectors | Breiter aktueller nDPI-Katalog | Vollständiger Dissector-Katalog und exakte Edge Cases |
| JSON | Vollständige Top-Level-Objekte/Arrays, begrenzt auf 64 KiB | Generic JSON in nDPI 6.0 | Mehrpaketige/fragmentierte JSON-Streams und exakte nDPI-Confidence-Semantik |
| MessagePack | Vollständige Werte, Limits für Bytes/Tiefe/Knoten | Generic MessagePack in nDPI 6.0 | Exakte Confidence- und Mehrpaketsemantik |
| Meshtastic | Framing plus begrenzte Protobuf-Prüfung | nDPI 6.0 Dissector | Serielle/BLE-Pfade und Live-Frames |
| SBE | SOFH, endianess, Länge und Block-Länge | nDPI 6.0 Dissector | Vollständige SBE-Message-/Group-Semantik |
| Iris | TCP-Rahmen und Message-Type-Allowlist | nDPI 6.0 Dissector | Vollständiger Nachrichtenkatalog, Live-Handshake |
| NetMotion | Stateful UDP-IMP-Prüfung | nDPI 6.0 Dissector | Reale beidseitige Mobility-Captures |
| Nebula | UDP-Header, Typ/Subtyp, Counter | nDPI 6.0 Dissector | Vollständige bidirektionale Capturevalidierung |
| Yggdrasil | Meta-Preamble und WebSocket-Subprotocol | nDPI 6.0 Dissector | Alle Deployment-/Transportvarianten |
| Discord Call | UDP-Magic und response-gated 74-Byte-Handshake | nDPI 6.0 Call-Dissector | Vollständige Media-Call-Flowvalidierung |
| TLS SNI-App-Mapping | Ausgewählter nDPI-6.0-Hostmatch-Auszug | Generierte/upstream Domain-Tabellen und weitere App-Matches | Vollständiger und automatisch aktualisierter Hostkatalog, ECH-limitiert |
| TLS ALPN | AnyDesk, libp2p anhand ClientHello-ALPN | nDPI 6.0 ALPN-Subclassifier | Vollständige ALPN-Liste und nachgelagerte Fingerprints |
| Netify `nsd` | Unterstützter Ausdruckssubset wird dekodiert und ausgewertet | Netify Agent v5 Soft-Dissector-Laufzeit | Echter Agent-v5-Datensatz und vollständige Operator-/Field-Parität |
| Netify App-/Domain-Signaturen | Parserkern und Community-Pfad | Laufzeitdatei und regelmäßige Updates | Validierung mit einer real installierten v5-Datei, Update/Lifecycle/Overlay |
| Netify IDs | Unverifizierte ID-Namen bleiben name-only | Protokoll-ID-Raum ist Agent-kompiliert | Keine erfundenen ID-Zuordnungen; weitere IDs nur aus verifizierter Quelle |
| nDPI Risk Engine | Ausgewählte frühere portierte Risiken plus vorhandene Go-Regeln | Aktuelle vollständige Risk Engine | Slow-DoS, vollständige TLS/HTTP/DNS-Risiken und identische Confidence |
| JA3/JA4 | Bestehende ausgewählte TLS-Fingerprints | Umfangreichere aktuelle Fingerprint-Engine | Vollständige neue Fingerprint-/Risk-/USDT-Funktionen |
| Out-of-tree Dissector | Nicht implementiert | nDPI 6.0 kann externe Dissectoren laden | Plugin ABI / Loader |

## Interpretation

Go415 verbessert die Erkennung gezielt und testbar. Das Projekt bleibt eine
unabhängige Go-Implementierung und ist weder ein Wrapper um `libndpi` noch ein
vollständiger Ersatz für nDPI 6.0 oder Netify Agent v5. Die genannten
Protokoll- und Hostregeln sind ein klar abgegrenzter Teilumfang.
