# Go398 – SCTP Stream-Limits und Add Streams (RFC 6525)

## Ergänzt

- INIT/INIT-ACK `a_rwnd` wird gegen den RFC-9260-Mindestwert 1500 geprüft.
  Beide Stream-Anzahlen bleiben nicht-null; INIT-ACK `Outbound Streams` darf
  den im INIT der Gegenseite angekündigten `Inbound Streams`-Grenzwert nicht
  überschreiten.
- Association-State speichert die endpoint-lokalen Outbound-/Inbound-Stream-
  Counts aus beiden beobachteten INIT-Richtungen. Für jedes Datenpaket gilt
  pro Richtung die nutzbare Grenze `min(sender Outbound, peer Inbound)`;
  Stream-IDs sind nullbasiert und müssen unter dieser Grenze liegen.
- RE-CONFIG (Chunk 130) wird bei vollständig beobachtetem INIT/INIT-ACK nur
  akzeptiert, wenn beide Supported-Extensions-Listen Chunk-Typ 130 anbieten.
  Bei Mitschnitten ohne beide Aushandlungshälften bleibt Midstream-Best-Effort.
- Add Outgoing Streams (Parameter 17) wird richtungsgebunden mit Request-
  Sequenznummer und Anzahl vorgemerkter Streams erfasst. Erst eine passende
  positive RE-CONFIG-Response (Result 1 = tatsächlich ausgeführt) erweitert die Outbound-Streams
  des Anforderers und die Inbound-Streams des Peers.
- Add Incoming Streams (Parameter 18) erhöht den Stream-Zähler nicht selbst
  und wird nicht fälschlich über eine positive Type-16-Response abgeschlossen.
  Nach RFC 6525 Abschnitt 5.2.6 folgt der angefragte Peer mit einer eigenen
  Add-Outgoing-Streams-Anforderung (Type 17); erst deren positive Antwort
  erweitert die korrespondierenden Stream-Limits.
- Stream-Anzahlen werden auf den 16-Bit-Stream-Identifier-Raum (maximal 65536
  nullbasierte IDs) begrenzt. Die vorhandenen RE-CONFIG-Limits von 128
  Requests/60 Sekunden bleiben aktiv.
- Ergänzte, nicht ausgeführte Regressionstestfälle prüfen initiale Stream-
  Grenzen, Add-Outgoing-Antwortsemantik, Type-18-/Type-17-Kopplung, abgelehnte
  Anfragen, `a_rwnd`-Mindestwert, INIT-ACK-Streamlimit und RE-CONFIG-
  Supported-Extensions-Negotiation.
- `VERSION`, OpenWrt-`PKG_VERSION`, Verifikationsscript und aktuelle
  Dokumentationsverweise sind auf Go398 synchronisiert.

## Grenzen

- Stream-Grenzen können nur strikt geprüft werden, wenn beide INIT-Richtungen
  sichtbar waren. Bei Midstream-Captures bleiben Stream-IDs best-effort.
- Add-Incoming-Anforderungen werden nicht über eine eigene Sequenz-/Replay-
  State-Machine mit der späteren Add-Outgoing-Anforderung verknüpft. Die
  effektive Stream-Erweiterung wird dennoch ausschließlich aus einer positiv
  bestätigten Type-17-Anforderung übernommen.
- Keine monotone RE-CONFIG-Request-Sequenz-/Replay-Prüfung, keine globale
  Ein-Request-in-flight-/RTO-/Retransmission-Semantik und kein vollständiger
  Deferred-Reset-/SACK-/Cumulative-TSN-State.
- Keine vollständige SCTP-TCB-, Multihoming-/ASCONF-, Pfadmanagement-,
  Socket-Notification- oder Fehlerreaktions-Implementierung; keine vollständige
  nDPI-/Netify-Agent-1:1-Parität.

## Nicht ausgeführt

Keine Go-Tests oder Builds, kein `go vet`, keine `-race`-Ausführung, kein
OpenWrt-SDK-/IPK-Build, kein privilegierter Live-Capture und keine
Routerinstallation/-tests. Ausgeführt wurden nur Quellbearbeitung, `gofmt`,
Versions-/Dokumentationsabgleich sowie ZIP- und SHA-256-Prüfung.

Referenzen: RFC 9260 Abschnitte 3.3.2, 5.1.1; RFC 6525 Abschnitte 4.5,
4.6, 5.1.5, 5.1.6, 5.2.5 und 5.2.6.
