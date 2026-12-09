# Portierungs-Audit Go393

## In diesem Stand ergänzt

- Vorhaltezone für SCTP-DATA-M-/E-Fragmente, die vor dem B-Fragment beobachtet
  werden.
- Übernahme passender TSNs B+1 bis B+16 bei späterem Eintreffen von B, mit
  korrekter Serial-Number-Arithmetik über den 32-Bit-TSN-Wrap.
- Weiterverwendung der Go392-Lücken-Reassembly und der vorhandenen Ressourcen-
  und TTL-Grenzen.
- Regressionstests für E → M → B sowie die Grenzen des Vor-B-Puffers ergänzt.
- `VERSION`, OpenWrt-Paketversion, Versions-Prüfscript, README und
  Paritätsmatrix auf Go393 synchronisiert.

## Weiterhin offen

- SCTP-Association-Lebenszyklus (INIT, INIT-ACK, COOKIE, Verification Tag).
- SACK-/Congestion-/Gap-Report-Semantik und vollständige TSN-/Association-
  Verwaltung.
- Mehrere parallel fragmentierte Streams/Nachrichten derselben Association.
- I-DATA (RFC 8260) einschließlich MID-/FSN-Reassembly.
- Retransmission-Vergleich anhand Chunk-Inhalt, SCTP-Forward-TSN und weitere
  SCTP-Erweiterungen.
- Vollständige nDPI-/Netify-Agent-SCTP-Metadaten und Extra-Packet-Callbacks.
- Allgemeine Protokoll-, Risiko-, Event- und Netify-Agent-Parität.

## Nicht ausgeführt

Keine Go-Tests oder Builds, kein `go vet`, keine `-race`-Ausführung, kein
OpenWrt-SDK-/IPK-Build und keine Routerinstallation/-tests. Ausgeführt wurden
nur `gofmt`, Quell-/Dokumentationsabgleich sowie Archiv- und Prüfsummenprüfung.

Details: `CHANGES-Go393.md` und `PARITY-MATRIX-Go393.md`.
