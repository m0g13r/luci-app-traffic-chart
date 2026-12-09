# Go268 – native TCP-Protokollfamilien erweitert

## Umsetzung

- Ergänzung eigenständiger TCP-Dissektoren für HTTP/1.x, HTTP/2-Prior-Klartext,
  FTP, SMTP, POP3, IMAP sowie SMB1/SMB2.
- HTTP prüft Request-/Statuszeile, Header-Syntax und bei HTTP/1.1-Requests den
  Host-Header. Der HTTP/2-Prior-Klartext-Preface wird als eigene gültige
  Startsignatur erkannt; verschlüsseltes HTTPS bleibt im bestehenden TLS-Pfad.
- FTP, SMTP, POP3 und IMAP validieren protokollspezifische Client-Kommandos,
  Serverantworten und vollständige CRLF-Steuerzeilen statt beliebigen Text auf
  den bekannten Ports zu labeln.
- SMB prüft SMB1-/SMB2-Protokollsignatur, Headerlänge, SMB2-Structure-Size und
  Command-ID sowie das optionale RFC-1002-NetBIOS-Session-Framing.
- TCP-Reassembly bleibt je Flow begrenzt und wird für die neuen Dissekoren nur
  auf den jeweiligen Kandidatenports aktiviert. Bei Lücken wird nur nach einem
  plausiblen Protokollpräfix neu synchronisiert.
- Der IPv4-/IPv6-AF_PACKET-BPF-Filter nimmt die TCP-Kandidatenports für HTTP,
  FTP, SMTP, POP3, IMAP und SMB auf. Die Payload-Prüfung in Go bleibt zwingend;
  Ports allein erzeugen keine App-Zuordnung.
- App-Label-Priorität, `native_dpi_map`, Conntrack-Zähler und bestehende
  Aggregation bleiben unverändert. Keine libndpi-Abhängigkeit, kein nDPI-Code
  und keine Signaturtabellen wurden übernommen.

## Regressionstests

- HTTP/1.1 Request/Response, HTTP/2-Preface und Negativfälle für Host,
  Methoden-Token, Statuscode, Header-Syntax und Zeilenenden.
- FTP-, SMTP- und POP3-Kommandos sowie Server-Banner/-Antworten und
  Negativfälle für unbekannte Kommandos oder fehlende Argumente.
- IMAP-Greeting, getaggte Kommandos/Antworten, numerische ungetaggte Antworten
  und ungültige Zeilen.
- SMB1-/SMB2-Header, NetBIOS-Session-Länge, falsche SMB2-Structure-Size und
  abgeschnittene Frames.
- Ende-zu-Ende-Klassifizierung auf den Kandidatenports, HTTP-TCP-Segmentierung
  und Ablehnung von HTTP-Signaturen auf nicht konfigurierten Ports.
- IPv4-/IPv6-BPF-Kandidaten für HTTP, FTP, SMTP, POP3, IMAP und SMB; weiterhin
  Ablehnung beliebiger TCP-Ports.

## Grenzen

- Dies sind Protokollfamilien, keine konkreten Browser-, Mail- oder
  File-Transfer-Anwendungen.
- HTTPS, FTPS, SMTP über implizites TLS, POP3S und IMAPS werden nicht als
  Klartext klassifiziert; ihre sichtbaren TLS-Metadaten bleiben Aufgabe des
  TLS-/SNI-/Fingerprint-Pfads.
- HTTP wird anhand des sichtbaren HTTP/1.x-Nachrichtenanfangs oder HTTP/2-
  Prior-Klartext-Preface erkannt; HTTP/3 bleibt im QUIC-Pfad und ist nicht Teil
  dieses TCP-Schritts.
- SMB-Prüfung ist eine Nachrichten-/Headererkennung, keine vollständige
  SMB-Semantik oder Dateioperation-Auswertung.
- Weitere Protokollfamilien, vollständige Testsuite, echter SDK/IPK-Build und
  Router-/NSS/PPE-Hardwareabnahme bleiben offen. Vollständige funktionale
  1:1-Parität bleibt verbindliches Ziel.

## Verifikation in dieser Arbeitsumgebung

- Gezielte native-DPI- und IPv4-/IPv6-BPF-Regressionstests: PASS.
- Gezielte neue Tests mit Race Detector: durch Ausführungslimit abgebrochen;
  daher nicht als PASS gewertet.
- Vollständige Laufzeittestsuite, echter OpenWrt-SDK/IPK-Build und
  Hardwareabnahme sind keine bestandenen Gates dieses Schritts.
