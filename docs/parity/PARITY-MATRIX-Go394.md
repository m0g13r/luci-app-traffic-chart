## Go394 – SCTP-I-DATA nach RFC 8260

| Bereich | Go394-Portierung | Grenze |
|---|---|---|
| I-DATA-Chunk | Typ 64 mit TSN, SID, MID, PPID/FSN und B/E/U-Flags; Längen-/Paddingprüfung | Extension-Aushandlung im Association-Handshake nicht validiert |
| Reassembly | FSN-basiert, nicht TSN-basiert; B hat implizit FSN 0; E erst nach lückenloser Folge | Maximal 16 ausstehende Folgefragmente und 4096 Bytes |
| Interleaving | Je SCTP-Association-Richtung ein offener Kontext pro Stream-ID; unterschiedliche Streams können parallel laufen | Mehrere Nachrichten desselben Streams und vollständige MID-/FSN-Wrap-Semantik offen |
| Umordnung | M-/E-Fragmente vor B gepuffert; nach B in FSN-Reihenfolge übernommen | SACK-/I-FORWARD-TSN-/Association-State offen |
| Klassifikation | PPID 46, vollständige Reassembly und Diameter-Längen-/Headerprüfung; Single-Chunk B+E | Andere I-DATA-PPIDs und WebRTC/DTLS bleiben uninterpretiert |
| Ressourcen | DATA und I-DATA teilen 128 Zustände; 16 Fragmente, 4096 Byte/Nachricht, 8 s TTL | Vollständige nDPI SCTP Callback-/Metadatenparität offen |

Details: `CHANGES-Go394.md` und `PORTIERUNGS-AUDIT-Go394.md`.
