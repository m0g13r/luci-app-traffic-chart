# Go396 – SCTP RE-CONFIG / Stream Reconfiguration

| Bereich | Go396-Portierung | Grenze |
|---|---|---|
| RE-CONFIG (130) | Chunk-Typ, ein bis zwei Parameter, TLV-Länge und Padding-Schritt validiert | Keine SCTP-Association-Engine / kein ABORT bei Protocol Violation |
| Parameter 13/14 | Outgoing-/Incoming-SSN-Reset, Sequenzfelder und Stream-IDs dekodiert; Type 13 kann Type 14 per Response-Sequence implizit bestätigen | Keine vollständige monotone Request-Sequenz- und Replay-Verwaltung |
| Parameter 15/16 | Association-Reset-Request sowie Response Result 0–6; Type-15-Antwort muss das Next-TSN-Paar enthalten | Next-TSNs werden nicht in einen Association-TSN-Scheduler übernommen; keine Cumulative-ACK-/Deferred-Queue |
| Parameter 17/18 | Add-Outgoing-/Add-Incoming-Stream-Requests einschließlich Stream-Anzahl strukturell dekodiert | Stream-Limits und erfolgreich hinzugefügte IDs werden nicht gespeichert |
| Parameterkombinationen | Einzelparameter und RFC-6525-konforme Paare (13+14, 17+18, 16+13, 16+16) | Keine Protokollfehler-Signalisierung für ungültige Pakete |
| Reset-Ausführung | Erst nach erfolgreichem Response Result 0/1; Result 6 bleibt offen; Stream-Reset richtungs-/SID-spezifisch; Type 15 beide Richtungen | Kein vollständiger Stream-SSN-/TSN-Zustand; nur DPI-Reassembly wird gelöscht |
| Peer-Reset | Outgoing-Reset mit passender Response-Sequence bestätigt vorheriges Incoming-Reset implizit | Kein kompletter Collision-/Simultaneous-Reset-State |
| Unbekannte Parameter | RFC-4960-Action-Bits für skip/continue oder stop processing | Keine Erstellung eines SCTP-ERROR-/ABORT-Chunks im Beobachter |
| Ressourcen | 128 ausstehende Requests, 60 s TTL; bestehende DATA-/I-DATA-Caps unverändert | Kanonisches Endpunkt-Tupel statt voller Association-ID/INIT-/Verification-Tag-State |

Details: `CHANGES-Go396.md` und `PORTIERUNGS-AUDIT-Go396.md`.
