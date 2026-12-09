## Go393 – verspäteter SCTP-DATA-B-Chunk

| Bereich | Go393-Portierung | Grenze |
|---|---|---|
| Vor-B-Zustand | M-/E-Chunks werden gespeichert, ohne die Nachricht vorzeitig zu klassifizieren | Ein Fragmentkontext je Richtung/Association-Key |
| Adoption nach B | Passende TSNs B+1 bis B+16 werden in TSN-Reihenfolge übernommen | Mehr als 16 TSN Abstand wird verworfen |
| TSN | Serial-Number-Arithmetik einschließlich Wrap | Keine Association-/SACK-Semantik |
| Ressourcen | 16 Fragmente, 4096 Bytes, 128 Zustände, 8 Sekunden TTL | Retransmissions ohne Inhaltsvergleich dedupliziert |
| Klassifikation | Erst vollständige B-bis-E-Reassembly plus Diameter-Headerprüfung | I-DATA (RFC 8260) bleibt offen |

Details: `CHANGES-Go393.md` und `PORTIERUNGS-AUDIT-Go393.md`.
