# Go341 – nDPI-4.6-`TLS_FATAL_ALERT`

`TLS_FATAL_ALERT` war definiert, wurde aber von keinem Dissector gesetzt.

Regel (nDPI 4.6 `ndpi_search_tls_tcp()`): Ist das erste Byte des
Richtungspuffers ein gueltiger TLS-Content-Type (20-26), werden alle vollstaendigen
Records durchlaufen. Ein Alert-Record (Typ `0x15`) mit mindestens 7 Byte
Gesamtlaenge und Level-Byte `2` setzt `TLS_FATAL_ALERT`. Wie in nDPI wird auf den
Rohbytes geprueft; ob der Record schon verschluesselt ist, wird nicht erkannt
(ein verschluesselter TLS-1.2-Alert kann deshalb zufaellig Level 2 treffen).

Umsetzung:
- `ndpiTLSStreamHasFatalAlert()` (`ndpi_tls_risks.go`): reine Funktion, bricht an
  einem unvollstaendigen Record ab und wartet auf mehr Daten.
- `native_dpi.go`: Im Extra-Packet-Fenster eines TLS-Flows (ab gueltigem
  ClientHello) wird jede Richtung geprueft (`nativeDPITLSExtraFlowState.matchesPacket`).
  Das Risiko landet in `extra.ndpiRiskBits` und im Flow-Zustand und wird mit allen
  Abschlusspfaden (ServerHello, Paketbudget, Fensterende) auf beiden Tuple-Richtungen
  veroeffentlicht. Ein Alert, der im selben Stream wie das ServerHello liegt, wird
  vor dessen Auswertung erfasst.

Tests (`ndpi_tls_risks_test.go`): elf Faelle der Alert-Erkennung (fatal, warning,
vor/nach Handshake-Record, unvollstaendig, zu kurz, falscher Content-Type, 19 ausserhalb
20-26, Application Data mit Level 2, Rest-Fragment) und ein Ende-zu-Ende-Test fuer
Server- und Client-Alert ohne ServerHello. Mutationskontrolle: ohne die Zuweisung an
`extra.ndpiRiskBits` schlaegt der Ende-zu-Ende-Test an.

Verifikation: gofmt, `go vet` (amd64, arm, arm64, mipsle), Fokuslauf ueber
NativeDPI/NDPI/TLS/SNI/Fingerprint/JA3/JA4/QUIC/Risk/ALPN/Alert bestanden.
Nicht ausgefuehrt: vollstaendige Suite, Race-Lauf.

Weiterhin ohne Dissector: Zertifikatsrisiken (self-signed, abgelaufen, Name-Mismatch,
Validity zu lang, laeuft bald ab, Malicious SHA1), QUIC-ServerHello-Cipher.
