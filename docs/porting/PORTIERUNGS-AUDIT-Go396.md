# Portierungs-Audit Go396

## In diesem Stand ergänzt

- SCTP RE-CONFIG Chunk (130) mit Parser für RFC-6525-Parameter 13 bis 18.
- Validierung der erlaubten Parameterkombinationen, TLV-Grenzen, Response-
  Result-Codes sowie des optionalen Next-TSN-Paars bei Association-Reset.
- RFC-4960-Action-Bit-Behandlung für unbekannte Parameter; TLV-Padding wird
  übersprungen und nicht als Nutzinhalt interpretiert.
- Begrenzter, richtungsgebundener Pending-State für Stream- und Association-
  Reset-Anforderungen, inklusive 60-Sekunden-TTL und 128-Request-Cap.
- Erfolgreiche Antwortbehandlung für DATA-/I-DATA-Reassembly, einschließlich
  impliziter Bestätigung einer Incoming-Reset-Anforderung durch den passenden
  Outgoing-Reset-Request.
- Regressionstestfälle ergänzt und `gofmt` auf den geänderten Go-Dateien
  angewandt; Tests nicht ausgeführt.
- `VERSION`, OpenWrt-Paketversion, Versions-Prüfscript und Dokumentation auf
  Go396 aktualisiert.

## Weiterhin offen

- INIT/INIT-ACK Supported-Extensions-Aushandlung und Association-Lifecycle.
- Vollständige Verification-Tag- und Request-Sequenznummern-Verwaltung,
  Replay-/Reordering-Kontrolle und Ein-Request-in-flight-Regel.
- RTO, Retransmission, SACK, Cumulative TSN ACK, Deferred Reset Processing
  bis Sender's Last Assigned TSN sowie TSN-Rebase beim Association-Reset.
- Add-Stream-Verhandlung und aktualisierte Stream-Anzahl/Stream-ID-Grenzen.
- Vollständige gleichzeitige Reset-/Collision-Semantik und Fehler-/ABORT-
  Signalisierung.
- Vollständige SCTP-Association-Engine, mehrere parallele klassische DATA-
  Nachrichtenkontexte je Richtung sowie nDPI-/Netify-Agent-Parität.

## Nicht ausgeführt

Keine Go-Tests oder Builds, kein `go vet`, keine `-race`-Ausführung, kein
OpenWrt-SDK-/IPK-Build, kein privilegierter Live-Capture und keine
Routerinstallation/-tests. Ausgeführt wurden nur Quellbearbeitung, `gofmt`,
Versions-/Dokumentationsabgleich sowie ZIP- und SHA-256-Prüfung.

Details: `CHANGES-Go396.md` und `PARITY-MATRIX-Go396.md`.
