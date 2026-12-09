# Go395 – SCTP Partial Reliability (FORWARD-TSN / I-FORWARD-TSN)

## Änderung

Go395 ergänzt den SCTP-Diameter-Dissector um die zwei Partial-Reliability-
Steuerchunks:

- FORWARD-TSN (Chunk-Typ 192) liest den neuen kumulativen TSN-Punkt und die
  (SID, SSN)-Skip-Einträge nach RFC 3758. Ein klassischer DATA-Reassembly-
  Kontext wird verworfen, wenn der nächste benötigte TSN durch den neuen
  kumulativen Punkt übersprungen wurde oder ein Eintrag seine geordnete
  Stream-Sequenznummer abdeckt.
- I-FORWARD-TSN (Chunk-Typ 194) liest (SID, U, MID)-Einträge nach RFC 8260.
  Ein I-DATA-Kontext wird nur verworfen, wenn Stream-ID, Ordered-/Unordered-
  Modus und MID durch einen Skip-Eintrag abgedeckt sind.
- 16-Bit-SSN- und 32-Bit-MID-/TSN-Vergleiche verwenden SCTP-Serial-Arithmetic
  und berücksichtigen den Wraparound.
- Die bestehende Chunk-Reihenfolge im Paket bleibt erhalten; ein Skip-Chunk
  wirkt deshalb an seiner Position relativ zu benachbarten DATA-/I-DATA-Chunks.
- Der Parser prüft die Mindestlänge und Eintragsbreite beider Chunk-Typen sowie
  die bereits vorhandenen allgemeinen Chunk-Grenzen und Padding-Bytes.
- Die vorhandenen Grenzen bleiben unverändert: zusammen 128 DATA-/I-DATA-
  Reassembly-Kontexte, maximal 16 ausstehende Fragmente, 4096 Nutzdatenbytes
  je Nachricht und 8 Sekunden TTL.

## Tests ergänzt (nicht ausgeführt)

`native_dpi_go395_sctp_forward_test.go` deckt geordnete DATA-Skip-Einträge,
SSN-Wraparound, Lückensprung per kumulativem TSN, getrennte I-DATA-Streams,
Ordered-/Unordered-MID-Identität, MID-Wraparound und fehlerhafte
Eintragsbreiten ab.

## Grenzen

Die Aushandlung von Partial Reliability, I-DATA und I-FORWARD-TSN über INIT/
INIT-ACK Supported-Extensions wird nicht als vollständiger Association-State
geführt. Damit kann dieser DPI-Pfad unzulässige Kombinationen von DATA und
I-DATA bzw. FORWARD-TSN und I-FORWARD-TSN nicht zuverlässig als
Protocol-Violation erkennen oder per ABORT signalisieren. Es wird nur der
Abbruch der lokal gehaltenen, unvollständigen DPI-Reassembly portiert; die
SCTP-Empfangsqueue, cumulative-TSN-Ack-Fortschreibung, SACK-Gap-Blöcke,
Retransmissions-, Congestion- und Stream-Reconfiguration-Semantik werden nicht
implementiert. Die bestehende klassische DATA-Reassembly hält höchstens einen
Nachrichtenkontext je Richtungs-/Association-Key. Vollständige nDPI-SCTP-
Callback-/Metadatenparität ist damit nicht erreicht.

## Abnahme

Go-Quellcode mit `gofmt` formatiert. Nicht ausgeführt: `go test`, `go vet`,
Go-Build, `-race`, OpenWrt-SDK-/IPK-Build, Live-Capture und Router-/Hardwaretests.

Referenzen: [RFC 3758, Abschnitt 3.2](https://www.rfc-editor.org/rfc/rfc3758.html)
und [RFC 8260, Abschnitt 2.3.1](https://www.rfc-editor.org/rfc/rfc8260.html).
