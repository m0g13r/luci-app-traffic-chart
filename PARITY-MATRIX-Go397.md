# Go397 – SCTP Association und Supported Extensions

| Bereich | Go397-Portierung | Grenze |
|---|---|---|
| INIT / INIT-ACK | Fixed fields, Initiate Tag, a_rwnd, Stream-Anzahlen, Initial TSN und Parameter-TLVs strukturell dekodiert | Kein vollständiger Parameter-Aktions-/Fehlerreaktionspfad; Multihoming-Listen bleiben unmodelliert |
| State Cookie | INIT-ACK erfordert eine nichtleere State-Cookie-Parameterangabe; INIT verbietet sie | Cookie-Inhalt/MAC, Timestamp, Lifespan und Replay-Schutz werden nicht validiert |
| Verification Tags | Initiate Tags je Paket-Richtung gelernt; INIT-Tag 0 und INIT-ACK-Peer-Tag werden geprüft; bekannte Peer-Tags validieren Folgepakete | Kein vollständiger TCB-/Tie-Tag-/Simultaneous-Open-State; bei Mitschnittstart mitten in der Association bleibt Tag unbekannt |
| COOKIE-ECHO / COOKIE-ACK | Paketposition und bekannte Tags geprüft; beobachtetes Echo-/ACK-Paar markiert Aufbau als abgeschlossen | Keine State-Cookie-Authentifizierung; keine echte COOKIE-WAIT/COOKIE-ECHOED-State-Machine oder Retransmission |
| Supported Extensions (0x8008) | Chunk-Typ-Liste pro Richtung erfasst; I-DATA (64) / I-FORWARD-TSN (194) erst bei beidseitigem Angebot aktiv | Bei unvollständigem Handshake keine strikte Negotiation-Aussage |
| DATA-Paarung | Bei ausgehandeltem I-DATA werden klassisches DATA und DATA-FORWARD-TSN nicht als passender Datenmodus angenommen | Kein ABORT-Erzeugen bei Protocol Violation |
| I-DATA-Paarung | I-DATA nur mit beidseitiger 64-Ankündigung; I-FORWARD-TSN erfordert zusätzlich beidseitige 194-Ankündigung | Keine vollständige SCTP-Partial-Reliability- und SACK-Steuerung |
| Association-Cleanup | ABORT und SHUTDOWN-COMPLETE löschen beobachtete DATA-/I-DATA-/RE-CONFIG-Kontexte | Kein vollständiger SHUTDOWN-PENDING/-SENT/-RECEIVED-State |
| Ressourcen | 2048 Association-Paare, 10 Minuten TTL; alte Tag-Neustarts räumen Message-State | Key bleibt beobachtetes 4-Tupel; keine Multihoming-/ASCONF-Zuordnung |

## Weiterhin offen

- Cookie-MAC-Verifikation, Replay-/Stale-Cookie-Handling und vollständiges
  Association-State-Graph-Verhalten inklusive Duplikat-INIT, Restart, Tie-Tags
  und Simultaneous Open.
- TCB-Semantik für SACK, Gap Acknowledgments, Cumulative TSN ACK, Flight Size,
  Congestion Control, RTO/RTX, Receiver Window und Cumulative TSN-Verfolgung.
- Multihoming, ASCONF/ASCONF-ACK nach RFC 5061, Address Confirmation und Path
  Management.
- Vollständige Stream-Reconfiguration einschließlich Add-Streams-Ausführung,
  Deferred Reset bis Last Assigned TSN und simultaner Reset-Kollisionen.
- Vollständige SCTP-ERROR-/ABORT-Protokollreaktion sowie Authentifizierungs- und
  Chunk-Action-Semantik.
- Vollständige nDPI-/Netify-Agent-Protokoll- und Eventparität.

Details: `CHANGES-Go397.md` und `PORTIERUNGS-AUDIT-Go397.md`.
