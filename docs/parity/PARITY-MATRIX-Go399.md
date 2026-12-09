# Go399 – SCTP SACK und kumulative TSN-ACK-Beobachtung

| Bereich | Go399-Portierung | Grenze |
|---|---|---|
| SACK-Chunk (Typ 3) | Feste Felder, Zähler und exakte Chunk-Länge geprüft | Kein vollständiger Sender-SACK-Prozessor |
| Gap Ack Blocks | Einträge auf Start-Offset und Endbereich validiert | Keine Gap-Ack-Reneging-/Fast-Retransmit-Semantik |
| Duplicate TSNs | Anzahl und 32-Bit-Einträge vollständig längenvalidiert | Keine Duplicate-TSN-Statistik-/Notification-Ausgabe |
| Cumulative TSN Ack | Richtungsbezogen pro Association gespeichert; monotone 32-Bit-Serial-Arithmetik | Keine Flight-Size-/Retransmit-Queue-Abrechnung |
| Deferred Reset | Pending Type-13-Request wird markiert, wenn ACK `Sender's Last Assigned TSN` erreicht | Kein Receiver-Queue-/Timer-/`In progress`-Antwortautomat; finale RE-CONFIG-Response bleibt maßgeblich |
| Ressourcen | Assoc-State 2048/10 Minuten; Reconfig-Requests 128/60 Sekunden | Keine SACK-/Gap-Historie über den aktuellen kumulativen ACK hinaus |

## Weiterhin offen

- Vollständige SACK-Verarbeitung einschließlich Gap-Ack-Reneging, Miss
  Indicators, Fast Retransmit, Flight Size, T3-RTX/RTO und Congestion Control.
- Vollständige `a_rwnd`-/Receiver-Window-Verwaltung und Sender-Retransmit-Queues.
- Deferred Reset mit wartender DATA-Queue, Stream-spezifischer TSN-Schranke,
  `In progress`-Response, Timeout-/Retransmit- und finaler Response-Semantik.
- Vollständige SCTP-TCB, Multihoming-/ASCONF-/Path-Management, Simultaneous
  Open/Tie-Tags, Cookie-MAC/Replay-Validierung und Socket-Events.
- Vollständige nDPI-/Netify-Agent-Protokoll- und Eventparität.

Details: `CHANGES-Go399.md` und `PORTIERUNGS-AUDIT-Go399.md`.
