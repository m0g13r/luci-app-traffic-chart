# Go400 – SCTP Deferred-Reset-Barriere

| Bereich | Go400-Portierung | Grenze |
|---|---|---|
| Type-13 Outgoing SSN Reset | Request wird bis zur Bestätigung des `Sender's Last Assigned TSN` offen gehalten | Kein vollständiger RE-CONFIG-Request-/Timer-Automat |
| Positive Response vor SACK | Result 0/1 wird gepuffert und erst nach kumulativem ACK angewandt | Keine Erzeugung der Receiver-Antwort |
| SACK vor positiver Response | ACK-Barriere wird markiert; `In progress` bleibt offen | Finale Antwort muss im Capture beobachtet werden |
| DATA/I-DATA hinter der Barriere | Betroffene Streams werden bis zum Abschluss der Barriere nicht klassifiziert | Passive DPI kann die Pakete nicht puffern und erneut zustellen |
| Selektive Stream-Resets | Nicht betroffene Streams und TSNs bis einschließlich Last-Assigned-TSN bleiben analysierbar | Ein vollständiger SSN-/MID-Sequenznummernzustand wird nicht geführt |
| Ressourcen | Verwendet die vorhandenen Grenzen: 128 RE-CONFIG-Requests, 60 Sekunden TTL und begrenzte Message-Reassembly | Keine SCTP-Endpunkt-Queues oder Timer |

## Weiterhin offen

- Vollständige SACK-Verarbeitung einschließlich Gap-Ack-Reneging, Miss
  Indicators, Fast Retransmit, Flight Size, T3-RTX/RTO und Congestion Control.
- Vollständige `a_rwnd`-/Receiver-Window-Verwaltung und Sender-Retransmit-Queues.
- Tatsächliche Deferred-Reset-Queue mit lokalem Zurückhalten und Wiederfreigeben
  von DATA sowie RE-CONFIG-Response-/Timer-/Retransmit-Erzeugung.
- Association-weites TSN-Reset (Parameter 15), parallele/überlappende Requests,
  vollständige Request-Sequence-Replay- und Timer-Semantik.
- Vollständige SCTP-TCB, Multihoming-/ASCONF-/Path-Management, Simultaneous
  Open/Tie-Tags, Cookie-MAC/Replay-Validierung und Socket-Events.
- Vollständige nDPI-/Netify-Agent-Protokoll- und Eventparität.

Details: `CHANGES-Go400.md` und `PORTIERUNGS-AUDIT-Go400.md`.
