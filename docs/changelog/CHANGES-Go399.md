# Go399 – SCTP SACK-Parsing und kumulative TSN-ACK-Beobachtung

## Ergänzt

- SCTP-SACK (Chunk Typ 3) wird einschließlich `Cumulative TSN Ack`, `a_rwnd`,
  Gap-Ack-Block-Anzahl und Duplicate-TSN-Anzahl geparst. Die Gesamtlänge muss
  exakt mit den deklarierten Einträgen übereinstimmen.
- Gap-Ack-Blöcke werden auf nicht-null Start-Offsets und `End >= Start` geprüft;
  Duplicate-TSNs werden vollständig längenvalidiert. Die RFC-Empfehlung zu
  isolierten Gap-Ack-Blöcken wird nicht zu einer zusätzlichen MUST-Prüfung
  verschärft.
- Der kumulative TSN-ACK-Punkt wird pro Association und Datenrichtung geführt:
  Ein SACK von Richtung A nach B bestätigt TSNs in der Gegenrichtung B nach A.
- Aktualisierungen sind monoton und verwenden 32-Bit-Seriennummernarithmetik,
  einschließlich des Überlaufs von `0xffffffff` auf `0`. Rückwärts laufende
  oder verspätete SACKs lassen den gespeicherten ACK-Punkt unverändert.
- Ausstehende Outgoing-SSN-Reset-Requests (RFC 6525 Type 13) werden markiert,
  sobald der beobachtete kumulative ACK ihren `Sender's Last Assigned TSN`
  erreicht. Der finale positive RE-CONFIG-Response bleibt weiterhin das Signal,
  nach dem die vorhandene Stream-Reset-Reassembly-Bereinigung ausgeführt wird.
- Neue Regressionstestfälle in
  `go/internal/traffic/native_dpi_go399_sctp_sack_test.go` prüfen SACK-Längen,
  Gap-/Duplicate-Einträge, richtungsbezogene ACK-Zuordnung, monotone Updates,
  deferred-reset ACK-Markierung und TSN-Wrap. Sie wurden nicht ausgeführt.
- `VERSION`, OpenWrt-`PKG_VERSION`, Verifikationsscript und aktuelle
  Dokumentationsverweise sind auf Go399 synchronisiert.

## Grenzen

- Es wird kein vollständiger SCTP-Senderzustand geführt: keine ausstehenden
  DATA-Retransmit-Queues, Gap-Ack-Reneging-Behandlung, Miss-Indicators, Flight
  Size, T3-RTX/RTO, Fast Retransmit, Congestion Control oder vollständige
  `a_rwnd`-/Receiver-Window-Buchhaltung.
- Der gespeicherte kumulative ACK ist eine passive Capture-Beobachtung. Es wird
  keine SACK-Antwort erzeugt und kein SCTP-Endpunkt gesteuert. Deferred Reset
  wird nicht als vollständiger Receiver-Queue-/Timer-Ablauf modelliert; der
  beobachtete finale RE-CONFIG-Response bleibt maßgeblich.
- Bei fehlenden INIT-/INIT-ACK-Paketen sowie bei Multihoming-Adresswechseln
  ist der Association-Schlüssel nur best-effort.
- Keine vollständige SCTP-TCB-, Multihoming-/ASCONF-, Path-Management-,
  Socket-Notification- oder Fehlerreaktions-Implementierung; keine vollständige
  nDPI-/Netify-Agent-1:1-Parität.

## Nicht ausgeführt

Keine Go-Tests oder Builds, kein `go vet`, keine `-race`-Ausführung, kein
OpenWrt-SDK-/IPK-Build, kein privilegierter Live-Capture und keine
Routerinstallation/-tests. Ausgeführt wurden nur Quellbearbeitung, `gofmt`,
Versions-/Dokumentationsabgleich sowie ZIP- und SHA-256-Prüfung.

Referenzen: RFC 9260 Abschnitt 3.3.4 (SACK-Format und Cumulative TSN Ack);
RFC 6525 Abschnitt 5.2.2 (Deferred Reset Processing).
