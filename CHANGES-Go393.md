# Go393 – SCTP-DATA-Reassembly bei verspätetem B-Fragment

## Ausgangslage

Go392 hielt M-/E-DATA-Chunks nur dann, wenn bereits ein B-Chunk den
Nachrichtenanfang etabliert hatte. Bei Capture-Reihenfolge E → M → B gingen
die ersten Fragmente verloren, da ohne B kein Reassembly-Zustand existierte.

## Änderung (`go/internal/traffic/native_dpi_sctp.go`)

- Ein DATA-Chunk ohne B wird in einer eigenen Vorhaltezone gehalten; er wird
  ausdrücklich noch nicht als Nachrichtenanfang interpretiert und kann keine
  Diameter-Klassifikation auslösen.
- Der erste beobachtete TSN dient nur als Anker für ein symmetrisches
  ±16-TSN-Fenster. TSN-Abstände werden mit SCTP-Serial-Number-Arithmetik
  berechnet, einschließlich Wrap bei 2^32.
- Trifft B ein, werden Fragmente mit gleichem Stream, PPID und Unordered-Modus
  in der Reihenfolge B+1 bis B+16 übernommen. Ältere TSNs und Fragmente
  außerhalb dieses Fensters werden nicht in die Nachricht übernommen.
- Nach Übernahme wird die vorhandene Lücken-Reassembly ausgeführt. Eine
  Diameter-Klassifikation erfolgt weiterhin nur nach lückenloser
  B-bis-E-Zusammensetzung und erfolgreicher Diameter-Längenprüfung.
- Die Vorhaltezone nutzt die bestehenden Limits: maximal 16 Fragmente und
  4096 Nutzdatenbytes pro Zustand, maximal 128 Zustände und 8 Sekunden TTL.
  Der Speicher bleibt damit begrenzt; ein nicht aufgelöstes Fragmentset wird
  nicht klassifiziert.
- Ein neuer B-Chunk ersetzt wie zuvor einen anderen unvollständigen
  Nachrichtenkontext desselben gerichteten Association-Keys. Die Zuordnung
  unterstützt weiterhin nur einen aktiven Fragmentkontext pro Richtung und
  SCTP-Association-Key.

## Regressionen hinzugefügt

`native_dpi_go393_sctp_test.go` deckt die Reihenfolge E → M → B mit erfolgreicher
später Reassembly sowie TSN-Fenster- und Byte-Limits für die Vorhaltezone ab.
Die Tests wurden in diesem Portierungsschritt bewusst nicht ausgeführt.

## Grenzen

Weiterhin offen sind SCTP-INIT-/INIT-ACK-/COOKIE- und Verification-Tag-
Lebenszyklus, SACK-Verarbeitung, parallele fragmentierte Nachrichten über
mehrere Streams derselben Association, I-DATA (RFC 8260) mit MID/FSN,
Payloadvergleich von Retransmissions und vollständige nDPI-/Agent-SCTP-
Metadaten-/Extra-Packet-Semantik.

## Abnahme

Go-Dateien wurden mit `gofmt` formatiert. Nicht ausgeführt: `go test`, `go vet`,
Go-Build, OpenWrt-SDK-/IPK-Build, `-race`, privilegierter Live-Capture und
Router-/Hardwaretests.
