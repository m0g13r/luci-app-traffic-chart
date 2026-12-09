# Go395 – SCTP Partial Reliability

| Bereich | Go395-Portierung | Grenze |
|---|---|---|
| FORWARD-TSN (192) | Neuer kumulativer TSN-Punkt und (SID, SSN)-Einträge; bricht lokale DATA-Reassembly bei übersprungener erwarteter TSN oder abgedeckter geordneter SSN ab | Keine vollständige SCTP-Empfangsqueue oder SACK-Gap-Verwaltung |
| I-FORWARD-TSN (194) | (SID, U, MID)-Einträge; verwirft den I-DATA-Kontext nur bei passender Stream-/Order-/MID-Abdeckung | Supported-Extensions-Handshake und Association-Modus werden nicht vollständig verwaltet |
| Serial Arithmetic | 16-Bit-SSN sowie 32-Bit-MID/TSN mit Wraparound-Vergleich | RFC-Halbfensterannahme; keine vollständige Sequenzfensterverwaltung |
| Parsing | Chunk-Längen, Eintragsbreiten, Padding und Paket-Chunkreihenfolge validiert/beibehalten | Keine ABORT-/Protocol-Violation-Signalisierung |
| Ressourcen | Unverändert 128 DATA-/I-DATA-Kontexte, 16 Fragmente, 4096 Byte je Nachricht, 8 s TTL | Klassische DATA-Reassembly nur ein Kontext je Richtungs-/Association-Key |

Details: `CHANGES-Go395.md` und `PORTIERUNGS-AUDIT-Go395.md`.
