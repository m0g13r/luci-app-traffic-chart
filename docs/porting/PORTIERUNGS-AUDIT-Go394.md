# Portierungs-Audit Go394

## In diesem Stand ergänzt

- SCTP I-DATA Chunk Type 64 nach RFC 8260 in den bestehenden Chunk-Walk
  aufgenommen; DATA bleibt unverändert unterstützt.
- MID und SID werden getrennt ausgewertet; die Fragmentfolge erfolgt über FSN,
  nicht über TSN.
- Eine offene Nachricht je Stream-ID und Association-Richtung; verschiedene
  Streams können parallel reassembliert werden.
- M-/E-Fragmente vor dem B-Fragment werden begrenzt gespeichert und nach
  Eintreffen von B übernommen. Die B-Ankunft setzt implizit FSN 0.
- Diameter-Erkennung erst nach kompletter FSN-Folge und Längenprüfung.
- DATA- und I-DATA-Teilzustände teilen ein gemeinsames 128-Zustandslimit und
  dieselben 4096-Byte-/8-Sekunden-Grenzen.
- Regressionstestfälle ergänzt; nicht ausgeführt.
- `VERSION`, OpenWrt-Paketversion, Versions-Prüfscript und Dokumentation auf
  Go394 aktualisiert.

## Weiterhin offen

- Aushandlung des Supported-Extensions-Parameters und vollständiger
  SCTP-Association-/Verification-Tag-Lebenszyklus.
- SACK-/Gap-/Congestion-Zustand, FORWARD-TSN und I-FORWARD-TSN.
- Vollständige MID-/FSN-Serial-Arithmetic außerhalb der bewusst kleinen
  Fragmentgrenzen; mehrere offene Nachrichten derselben Stream-ID.
- DATA-/I-DATA-Protokollvermischung gegen den negotiated Association-Modus
  validieren.
- WebRTC-/DTLS-Entschlüsselung, sonstige I-DATA-PPIDs und vollständige nDPI-
  Extra-Packet-/Metadaten-Semantik.
- Vollständige nDPI-/Netify-Agent-Parität.

## Nicht ausgeführt

Keine Go-Tests oder Builds, kein `go vet`, keine `-race`-Ausführung, kein
OpenWrt-SDK-/IPK-Build, kein privilegierter Live-Capture und keine
Routerinstallation/-tests. Ausgeführt wurden nur `gofmt`, Quell-/Dokumentations-
abgleich sowie Archiv- und Prüfsummenprüfung.

Details: `CHANGES-Go394.md` und `PARITY-MATRIX-Go394.md`.
