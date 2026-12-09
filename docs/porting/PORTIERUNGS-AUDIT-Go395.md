# Portierungs-Audit Go395

## In diesem Stand ergänzt

- SCTP FORWARD-TSN (192) mit New Cumulative TSN und geordneten (SID, SSN)-
  Skip-Einträgen.
- SCTP I-FORWARD-TSN (194) mit (SID, Reserved/U, MID)-Einträgen.
- DATA-Kontextabbruch bei einer durch den kumulativen TSN-Punkt übersprungenen
  erwarteten TSN oder einer abgedeckten geordneten Stream-Sequenznummer.
- I-DATA-Kontextabbruch anhand von Stream-ID, Ordered-/Unordered-Bit und MID.
- 16-Bit-SSN- und 32-Bit-MID-/TSN-Serial-Arithmetic mit Wraparound.
- Parservalidierung der Chunk-Mindestlänge und Eintragsbreite; die Reihenfolge
  von Daten- und Steuerchunks wird beibehalten.
- Regressionstestfälle ergänzt; nicht ausgeführt.
- `VERSION`, OpenWrt-Paketversion, Versions-Prüfscript und Dokumentation auf
  Go395 aktualisiert.

## Weiterhin offen

- Vollständige INIT/INIT-ACK Supported-Extensions-Aushandlung für PR-SCTP,
  I-DATA und I-FORWARD-TSN.
- Association State, Verification-Tag-Lebenszyklus, SACK-/Gap-/Duplicate-
  Ack- und Congestion-Semantik.
- Durchsetzung der RFC-Modus-Paarung DATA/FORWARD-TSN gegenüber
  I-DATA/I-FORWARD-TSN einschließlich ABORT bei Protokollverletzungen.
- Vollständige Empfangsqueue, Retransmission, FORWARD-TSN-Fortschreibung und
  Stream-Reconfiguration.
- Mehrere parallele klassische DATA-Nachrichtenkontexte je Association-Richtung
  und vollständige nDPI-SCTP-Callback-/Metadatenparität.

## Nicht ausgeführt

Keine Go-Tests oder Builds, kein `go vet`, keine `-race`-Ausführung, kein
OpenWrt-SDK-/IPK-Build, kein privilegierter Live-Capture und keine
Routerinstallation/-tests. Ausgeführt wurden nur `gofmt`, Quell-/Dokumentations-
abgleich sowie Archiv- und Prüfsummenprüfung.

Details: `CHANGES-Go395.md` und `PARITY-MATRIX-Go395.md`.
