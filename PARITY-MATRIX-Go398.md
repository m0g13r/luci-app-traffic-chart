# Go398 – SCTP Stream-Limits und Add Streams

| Bereich | Go398-Portierung | Grenze |
|---|---|---|
| INIT/INIT-ACK Receiver Window | `a_rwnd >= 1500` geprüft | Kein Receiver-Window-/Buffer-Lifecycle |
| Initiale Stream-Anzahlen | OS/MIS je Endpoint gespeichert; INIT-ACK OS gegen INIT MIS geprüft | Nur bei beobachteten beiden Handshake-Richtungen strikt |
| Stream-ID-Prüfung | Daten-Stream-ID muss `< min(sender OS, peer MIS)` sein | Keine SACK-/TSN- oder TCB-Prüfung |
| Add Outgoing (Type 17) | Request wird vorgemerkt; Response 1 erweitert Requester-OS und Peer-MIS; Result 0 bleibt ohne Zähleränderung | Keine monotone Request-Sequenz-/Replay-Prüfung; keine Timer/Retransmission |
| Add Incoming (Type 18) | Keine direkte Änderung durch Type-18-Parameter; zugehörige Umsetzung läuft über Peer-Type-17 | Type-18-/Type-17-Paar wird nicht vollständig sequenzbasiert korreliert |
| RE-CONFIG Supported Extensions | Chunk 130 wird bei beidseitig beobachtetem Handshake nur bei beidseitiger Ankündigung akzeptiert | Bei Midstream oder unvollständiger Negotiation best-effort |
| Ressourcen | Vorhandene 128 Pending Requests/60 Sekunden; Stream-Anzahl auf 65536 begrenzt | Association-State weiter 2048/10 Minuten |

## Weiterhin offen

- Monotone Request-Sequence-Validierung, Duplikat-/Replay-Handling und die
  RFC-6525-Regel für höchstens einen Request in flight.
- Vollständige Type-18-Korrelation zur korrespondierenden Type-17-Anforderung,
  vollständige Add-Streams-Event-Semantik und konfigurierbare Ressourcenlimits.
- Deferred Reset Processing gegen Sender's Last Assigned TSN und SACK
  Cumulative TSN ACK; vollständige Association-Reset-Next-TSN-Verarbeitung.
- SCTP-TCB mit SACK, Gap Acknowledgments, Flight Size, RTO/RTX, Congestion
  Control, Receiver Window und Multihoming-/ASCONF-/Path-Management.
- Vollständige nDPI-/Netify-Agent-Protokoll- und Eventparität.

Details: `CHANGES-Go398.md` und `PORTIERUNGS-AUDIT-Go398.md`.
