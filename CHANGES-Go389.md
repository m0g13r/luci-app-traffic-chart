# Go389 – SCTP-CRC32c-Prüfung

## Änderung

- Der SCTP-Transportparser prüft die CRC32c-Prüfsumme des Common Headers
  (RFC 9260 Anhang A; Feld little-endian, Prüfsummenfeld bei der Berechnung 0).
  Ergebnis in `networkPacket.sctpChecksumInvalid`.
- Dreiwertige Semantik: Feld = 0 gilt als „unbekannt“ (Checksum-Offload bei
  lokal erzeugten Paketen, die vor der NIC mitgeschnitten werden) und wird
  akzeptiert. Ein Feld ≠ 0 mit falschem CRC32c wird wie in RFC 9260 Abschnitt
  8.4 verworfen: kein Diameter-Treffer, kein Start/Fortsetzen einer
  DATA-Fragment-Nachricht, ein vorhandener Teilzustand wird verworfen.
- Der Paketfluss selbst (Flow-Zähler, generische SCTP-Klassifizierung) bleibt
  unverändert; nur die DATA-Chunk-Auswertung ignoriert beschädigte Pakete.
- Tests (`native_dpi_go389_sctp_test.go`): RFC-3720-Vektor (32 Nullbytes →
  0x8A9136AA), unabhängiger bitweiser Referenz-CRC, korrekt/beschädigt/
  byte-vertauscht/offload-0, Diameter-Einzelnachricht, Fragmentabbruch.

## Grenzen

Weiterhin offen: Association-Zustand (INIT/INIT-ACK/COOKIE, Verification-Tag-
Lebenszyklus), TSN-Reordering/SACK-Semantik (außer-der-Reihe-Fragmente
verwerfen weiter die Teilnachricht), I-DATA (RFC 8260). Keine vollständige
SCTP-/nDPI-Parität.

## Abnahme

`go build`, `go vet`, `gofmt`, `go test ./...` mit Referenz-BusyBox 1.36.1
(siehe CHANGES-Go388.md). Keine Router-/SDK-Tests.
