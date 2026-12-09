# Portierungs-Audit Go398

## In diesem Stand ergänzt

- RFC-9260-Mindestprüfung für `a_rwnd` in INIT/INIT-ACK und Prüfung, dass
  INIT-ACK-Outbound-Streams das INIT-Inbound-Limit der Gegenseite nicht
  übersteigen.
- Pro Association und Richtung Speicherung der anfänglichen Outbound- und
  Inbound-Stream-Anzahlen; Daten-Stream-IDs werden gegen
  `min(sender OS, peer MIS)` validiert.
- RE-CONFIG-Chunk (130) setzt bei vollständig beobachtetem Handshake eine
  beidseitige Supported-Extensions-Ankündigung voraus.
- Add Outgoing Streams (Type 17) ändert die Stream-Limits erst nach einer
  passenden positiven Type-16-Antwort. Der Sender-Outbound-Count und der
  Peer-Inbound-Count werden gemeinsam erweitert.
- Add Incoming Streams (Type 18) wird nicht fälschlich wie eine direkt durch
  Type 16 bestätigte Erweiterung behandelt; die wirksame Erweiterung läuft über
  die korrespondierende Add-Outgoing-Anforderung des Peers.
- Neue Regressionstestfälle in
  `go/internal/traffic/native_dpi_go398_sctp_streams_test.go`; nicht ausgeführt.
- `VERSION`, OpenWrt-`PKG_VERSION`, Paket-Verifikationsscript und aktuelle
  Dokumentationsverweise auf Go398 synchronisiert.

## Weiterhin offen

- Vollständige SCTP-Association-State-Machine, Cookie-MAC-/Replay-Verifikation,
  Simultaneous-Open-/Tie-Tag-/Restart-Semantik und Multihoming.
- Monotone RE-CONFIG Request-Sequenznummern, Replay-/Duplicate-/In-flight-
  Handling, Timer-/Retransmission-Verhalten und vollständige Type-18-/Type-17-
  Sequenzkorrelation.
- Deferred Reset Processing gegen Last Assigned TSN, SACK-/Cumulative-TSN-
  Verwaltung sowie vollständige TSN-/SSN-Neustartsemantik.
- Volle SCTP-ERROR-/ABORT-Protokollreaktion, Path-Verwaltung, Socket-Events
  sowie vollständige nDPI-/Netify-Agent-Parität.

## Nicht ausgeführt

Keine Go-Tests oder Builds, kein `go vet`, keine `-race`-Ausführung, kein
OpenWrt-SDK-/IPK-Build, kein privilegierter Live-Capture und keine
Routerinstallation/-tests. Geprüft werden ausschließlich Formatierung,
Versions-/Dokumentationsabgleich sowie Archivintegrität.
