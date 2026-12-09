# Portierungs-Audit Go397

## In diesem Stand ergänzt

- Parser für SCTP INIT (1) und INIT-ACK (2), einschließlich Initiate Tag,
  Advertised Receiver Window, Inbound-/Outbound-Stream-Anzahl, Initial TSN und
  Parameter-TLV-Walk.
- State-Cookie-Parameterprüfung: erforderlich und nichtleer in INIT-ACK,
  unzulässig in INIT; doppelte State-Cookie-/Supported-Extensions-TLVs werden
  zurückgewiesen.
- Richtungsgebundener Association-Kontext mit Initiate Tags für beide Seiten;
  Prüfung der Tags in INIT, INIT-ACK, COOKIE-ECHO, COOKIE-ACK, normalen Paketen,
  ABORT und SHUTDOWN-COMPLETE.
- COOKIE-ECHO/COOKIE-ACK-Paketposition validiert; beide beobachteten Hälften
  markieren den Setup-Ablauf. Der Cookie wird nicht kryptographisch validiert.
- Supported Extensions (0x8008) und beidseitige Negotiation von I-DATA (64) und
  I-FORWARD-TSN (194); DATA-/I-DATA- und FORWARD-TSN-Paarung wird nur bei
  vollständiger beobachteter Angebotslage streng geprüft.
- ABORT und SHUTDOWN-COMPLETE löschen den beobachteten Association-Kontext und
  dazugehörige DATA-, I-DATA- und RE-CONFIG-Partial-State.
- Association-State ist auf 2048 Einträge/10 Minuten begrenzt und wird im
  Reader-Purge mit abgelaufenen Einträgen entfernt.
- Neue Regressionstestfälle unter
  `go/internal/traffic/native_dpi_go397_sctp_assoc_test.go`; nicht ausgeführt.
- `VERSION`, OpenWrt-`PKG_VERSION`, Paket-Verifikationsscript und aktuelle
  Dokumentationsverweise auf Go397 synchronisiert.

## Weiterhin offen

- State-Cookie-MAC-/Replay-Verifikation, vollständige INIT/INIT-ACK-/COOKIE-
  Zustandsmaschine, Duplikat-/Restart-/Simultaneous-Open-/Tie-Tag-Semantik.
- Vollständiger SCTP-TCB mit SACK, Cumulative TSN ACK, Flight Size, RTO,
  Retransmission, Congestion Control und Receiver-Window-Management.
- Multihoming, ASCONF, Path Validation/Failover und vollständige Address-Set-
  Zuordnung je Association.
- Vollständige Stream-Reconfiguration und Deferred Reset Processing.
- Vollständiger SCTP-Fehler-/ABORT-Ausgabepfad und nDPI-/Netify-Agent-Parität.

## Nicht ausgeführt

Keine Go-Tests oder Builds, kein `go vet`, keine `-race`-Ausführung, kein
OpenWrt-SDK-/IPK-Build, kein privilegierter Live-Capture und keine
Routerinstallation/-tests. Geprüft werden ausschließlich Formatierung,
Versions-/Dokumentationsabgleich sowie Archivintegrität.
