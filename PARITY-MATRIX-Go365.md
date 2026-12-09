# Go365 – Portierungs- und Abnahmestand

| Funktion | Go365-Stand | Grenze |
|---|---|---|
| SCTP DATA parsing | Chunk-Walk validiert Typ-/Längenfelder, 32-Bit-Alignment, Null-Padding und mindestens ein User-Data-Byte; Common-Header-Verification-Tag wird aus dem Transportparser übernommen | Keine CRC32c-Prüfung; unbekannte Chunk-Typen werden nur strukturell durchlaufen |
| Diameter über unfragmentiertes SCTP | PPID 46 plus B/E-Flags und passender Diameter-v1-Header; Netify-ID 237 bidirektional | PPID 47 (DTLS/Diameter) bleibt verschlüsselt/uninterpretiert |
| Diameter über fragmentiertes SCTP | B-/Middle-/E-DATA-Chunks werden über Pakete zusammengesetzt; TSNs müssen strikt aufeinanderfolgen, Stream-ID, PPID und U-Bit übereinstimmen; geordnete Nachrichten vergleichen SSN, ungeordnete ignorieren SSN; 32-Bit-TSN-Wrap unterstützt | Reassembly nur für in Capture-Reihenfolge beobachtete Fragmente; bei Verlust/Reordering wird verworfen; keine I-DATA-Interleaving-Unterstützung |
| SCTP-Richtungs-/Association-Key | Kanonisches IP-/Port-4-Tupel, Richtung und Verification Tag isolieren partielle Nachrichten | Keine echte Association-State-Machine, keine SCTP-Multihoming-/Pfadwechselbehandlung |
| Reassembly-Ressourcen | Maximal 128 offene Nachrichten, 4096 Datenbytes je Nachricht und acht Sekunden Inaktivitäts-TTL; ältester Zustand wird verdrängt | Konservative DPI-Grenzen, keine vollständige SCTP-Stack-/SACK-/Retransmission-Verarbeitung |
| Negativabgrenzung | TSN-Lücken, falscher Stream, falsches Verification Tag, PPID-Inkonsistenz, ungültige Chunk-Längen, Non-zero-Padding, zu große Nachrichten und PPID 47 werden nicht als Diameter klassifiziert | Keine CRC32c-Prüfung als zusätzliche Paketvalidierung |
| `dpi.map` | Bestehende Netify-/nDPI-Zuordnung ID 237 wird nach vollständiger Nachricht bidirektional publiziert; vor Abschluss bleibt nur generisches SCTP | Kein SCTP-spezifisches Schema für PPID-/Stream-Metadaten |
| Verifikation | Gezielte Go365-/Go364-Regressionen bestanden; alle Pakete/Test-Binaries testkompiliert; `go vet` und Daemon-Build mit temporärem Compile-Stub bestanden | Vollsuite mit echter LibInjection-Abhängigkeit, echter OpenWrt-SDK-/IPK-Build und Hardware-Abnahme offen |
| Vollständige nDPI-/Netify-Parität | Weiterhin nicht erreicht | Out-of-order-/loss-tolerante SCTP-Reassembly, I-DATA, CRC32c, Multihoming, weitere SCTP-Anwendungsdissektoren sowie Netify-Agent-/Plugin-Parität offen |
