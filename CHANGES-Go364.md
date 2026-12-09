# Go364 – Diameter über SCTP-DATA-Chunks

## Implementiert

- Der SCTP-Transportpfad läuft weiterhin ohne TCP-/UDP-Flowbudget durch den
  allgemeinen IP-Protokollpfad. Vor der generischen `SCTP`-Zuordnung werden
  jetzt vorhandene SCTP-Chunks mit einer defensiven Längen- und 32-Bit-
  Padding-Prüfung durchlaufen.
- SCTP-DATA-Chunks werden nur dann als Diameter-Kandidat geprüft, wenn die
  B- und E-Flags gemeinsam gesetzt sind und der PPID 46 (Diameter-Klartext)
  lautet. Der enthaltene Diameter-Header muss Version 1 und eine exakt passende
  24-Bit-Gesamtlänge haben; danach wird dieselbe Command-/Flags-Signatur wie
  beim bestehenden TCP-Dissector verwendet.
- PPID 47 (DTLS/SCTP) wird nicht als Klartext-Diameter interpretiert.
  Unvollständige SCTP-Nachrichtenfragmente, unbekannte PPIDs, fehlerhafte
  Chunk-Längen, fehlendes Padding und inkonsistente Diameter-Längen fallen
  auf die generische SCTP-IP-Protokollklassifizierung zurück.
- Erfolgreiche Diameter/SCTP-Erkennung verwendet die bestehende Netify-/nDPI-
  Protokollzuordnung (ID 237) und publiziert beide Tuple-Richtungen mit dem
  Transportnamen `sctp` in `dpi.map`.

## Verifikation

- Regressionen decken PPID 46, bidirektionales `dpi.map`, PPID 47, fehlende
  B-/E-Flags, fehlerhafte SCTP-Chunk-Längen, fehlendes Padding,
  Mehrfach-Chunks und falsche Diameter-Gesamtlängen ab.
- Die Go-Regressionen wurden mit einem temporären Compile-Stub für
  `libinjection-go` ausgeführt. Dieser Stub liefert absichtlich keine SQLi-
  Erkennung, liegt außerhalb des Repositories und darf nicht in ein Release
  gelangen.
- Die vollständige Testsuite mit echter LibInjection-Abhängigkeit, ein echter
  OpenWrt-SDK-/IPK-Build und Router-/Hardwareabnahme sind weiterhin nicht
  bestätigt.

## Grenze

Es gibt noch keine SCTP-Association-/TSN-Reassembly. DATA-Nachrichten, die über
mehrere SCTP-DATA-Chunks fragmentiert sind, werden nicht zu einer Nachricht
zusammengesetzt. Die Implementierung nutzt den registrierten PPID 46 für
Klartext-Diameter und versucht keine Entschlüsselung von PPID 47.

Referenz: RFC 6733, Abschnitte 2.1/11.5 (Diameter PPID 46 und DTLS/Diameter
PPID 47): https://www.rfc-editor.org/rfc/rfc6733.html
