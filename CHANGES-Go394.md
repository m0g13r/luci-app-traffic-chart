# Go394 – SCTP-I-DATA-Reassembly (RFC 8260)

## Änderung

Go394 ergänzt die Diameter-Erkennung über SCTP um den I-DATA-Chunk (Typ 64)
und die Fragment-Reassembly nach RFC 8260:

- Der Chunk-Parser prüft I-DATA-Längen, 32-Bit-Padding und die vollständige
  Chunk-Kette zusammen mit den bisherigen DATA-Chunks.
- Das B-Fragment liefert PPID und setzt die implizite FSN 0; Folgefragmente
  werden nach FSN zusammengesetzt. TSNs werden nicht als Nachrichtenreihenfolge
  missverstanden.
- Die Zuordnung erfolgt nach Association-Richtung/Verification-Tag und
  Stream-ID. MID und U-Bit werden im Zustand validiert. So können Nachrichten
  unterschiedlicher Streams parallel offen sein, ohne dass ihre Fragmente
  zusammenlaufen. Mehrere gleichzeitig offene Nachrichten desselben Streams
  werden nicht unterstützt (RFC-8260-Interleaving gilt zwischen Streams).
- E-/M-Fragmente dürfen vor B eintreffen und werden bis zur späteren B-Ankunft
  begrenzt vorgemerkt. Ein E-Fragment wird nur nach lückenloser FSN-Folge als
  Nachrichtenende akzeptiert.
- Single-Chunk-I-DATA (B+E) wird direkt gegen PPID 46 und die Diameter-Länge
  geprüft. Bei fragmentierten Nachrichten erfolgt die Klassifikation erst nach
  vollständiger FSN-Reassembly und der bestehenden Diameter-Headerprüfung.
- DATA- und I-DATA-Kontexte teilen sich gemeinsam das Limit von 128 Zuständen.
  I-DATA nutzt max. 16 ausstehende Nicht-B-Fragmente, max. 4096 Nutzdatenbytes
  je Nachricht und dieselbe TTL von 8 Sekunden.
- Ungültige CRC32c-Pakete verwerfen wie bisher auch I-DATA-Teilzustände.

## Tests ergänzt (nicht ausgeführt)

`native_dpi_go394_sctp_idata_test.go` deckt I-DATA-Einzelchunk, FSN-basierte
Reassembly trotz abweichender TSN-Reihenfolge, verspätetes B, unabhängige
Streams, Zustands-/FSN-Grenzen sowie valide und zu kurze I-DATA-Chunks ab.

## Grenzen

Die I-DATA-Unterstützungs-Aushandlung aus INIT/INIT-ACK Supported-Extensions,
der vollständige SCTP-Association-/Verification-Tag-Lebenszyklus, SACK- und
I-FORWARD-TSN-Verarbeitung sowie vollständige MID-/FSN-Serial-Arithmetic für
Nachrichten mit mehr als 16 ausstehenden Fragmenten sind nicht portiert. PPID
wird wie bei DATA als Big-Endian-32-Bit-Wert ausgewertet. WebRTC-Data-Channel-
und DTLS/SCTP-Entschlüsselung sind nicht Bestandteil dieses Schritts. Die
Anwendungserkennung bleibt auf Diameter-PPID 46 beschränkt.

## Abnahme

Go-Quellcode mit `gofmt` formatiert. Nicht ausgeführt: `go test`, `go vet`,
Go-Build, `-race`, OpenWrt-SDK-/IPK-Build, Live-Capture und Router-/Hardwaretests.

Referenz: [RFC 8260, Abschnitte 2.1 und 2.2.3](https://www.rfc-editor.org/rfc/rfc8260.html).
