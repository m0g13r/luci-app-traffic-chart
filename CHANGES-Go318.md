# Go318 – Klartext-Credential-Risiken portiert

Go318 erweitert die native DPI-Risikoauswertung um die von nDPI 4.6 gesetzten
`CLEAR_TEXT_CREDENTIALS`-Trigger fuer FTP, POP3, IMAP und SMTP. Die Parser
behalten ihre unterschiedlichen Eingabebedingungen bei: FTP und POP3 pruefen
Payload-Praefixe auch ohne vollstaendiges CRLF; IMAP und SMTP benoetigen die
von nDPI erwarteten CRLF-terminierten Zeilen. Es gibt keine gemeinsame
Client-to-Server-Richtungssperre, weil die nDPI-4.6-Parser die Payloads in
beiden Richtungen anhand ihrer jeweiligen Syntax auswerten.

## Runtime-Implementierung

- FTP: Ein Payload-Praefix `USER` setzt das Risiko (case-sensitiv und ohne
  CRLF-Pflicht). `PASS` allein setzt es gemaess Referenzparser nicht.
- POP3: `USER` und `PASS` setzen das Risiko, sobald die Payload mehr als vier
  Bytes enthaelt; der Vier-Byte-Praefix wird ASCII-case-insensitive verglichen.
  Auch hier ist kein vollstaendiges CRLF erforderlich.
- IMAP: Ein syntaktisch passendes getaggtes `LOGIN` mit vorhandenem Username
  setzt das Risiko; ein numerischer Message-Sequence-Praefix wird unterstuetzt.
- SMTP: `AUTH PLAIN` bildet die nDPI-4.6-Schleife bytegenau nach: ab Byte 1
  wird `user_len` bei jedem NUL auf `i-1` gesetzt; nur ein nichtleerer letzter
  Wert setzt das Risiko. Das erste Byte muss nicht NUL sein, und ein vollstaendig
  gueltiger SASL-PLAIN-Dreifeldpayload wird nicht vorausgesetzt. Der Parser setzt
  `auth_done` auch bei zu kurzem oder nicht dekodierbarem Payload. `AUTH LOGIN`
  behaelt den Fortschritt im Flowzustand: Die Username-Zeile setzt das Risiko,
  ebenso die folgende Passwort-Zeile; danach endet die Extra-Credential-Analyse.
  Server-Challenges wie `334` und Fehlerantworten wie `535` veraendern den
  Client-Login-Fortschritt nicht.
- Die Parser erzwingen keine gemeinsame Paket-Richtung. Normale SMTP-
  Status-/Challenge-Zeilen wie `334` und `535` loesen aufgrund ihrer Syntax
  keinen Credential-Trigger aus; Rueckrichtungspayloads werden aber nicht
  pauschal verworfen.
- Bei der ersten Erkennung und bei spaeteren SMTP-Auth-Paketen werden die
  flow-scoped Risiko-Bits bidirektional in `dpi.map` geschrieben.
- Die nachgelagerte Pruefung folgt den nDPI-Fenstern: SMTP maximal 12 Extra-
  Pakete bis `auth_done`, POP3 maximal 7 Extra-Pakete bis ein Passwort erkannt
  wurde, FTP bis Paket 8 und IMAP innerhalb seines acht Pakete umfassenden
  Erkennungsfensters. FTP-/IMAP-Serverbanner beenden die Credential-Pruefung
  daher nicht vor einem folgenden Client-Kommando.
- Vorhandene `dpi.map`-Formate und Flow-JSON-Schemata bleiben unveraendert.
- Keine neuen OpenWrt-Runtime-Abhaengigkeiten; Paketversion steigt von `311`
  auf `312`.

## Verifikation

- `TestNDPI46MailCredentialRiskRules`: FTP-/POP3-/IMAP-Trigger, SMTP PLAIN und
  SMTP LOGIN inkl. Server-Challenge und Flowzustand.
- `TestNativeDPIMailCredentialsReachBothDPIMapDirections`: FTP-, POP3-, IMAP-
  und SMTP-Risiken sowie SMTP-LOGIN ueber mehrere Client-/Server-Pakete;
  beide Tuple-Richtungen muessen dieselben App- und Risk-Bits tragen.
- `TestNativeDPISMTPCredentialInspectionStopsAfterTwelveExtraPackets` und
  `TestNativeDPIPOP3CredentialInspectionStopsAtPasswordOrSevenExtraPackets`:
  Grenzen der nDPI-Extra-Packet-Fenster.
- `TestNativeDPIMailServerGreetingDoesNotHideLaterCredentialCommand`: FTP-
  und IMAP-Credentials nach einem zuerst erkannten Serverbanner.
- `go build ./...`, `go vet ./...` und Kompilierung aller `internal/traffic`-
  Tests (`go test ./internal/traffic -run '^$'`) erfolgreich.
- Fokussierte Mail-/DPI-/HTTP-Risikoregressionen erfolgreich.
- OpenWrt-Paketpruefung und SDK-Skript-Mock fuer OpenWrt 24.10.6 erfolgreich;
  erzeugte IPKs sind Testartefakte, kein Hardwaretest.
- `go test ./... -count=1` ueberschritt das 300-Sekunden-Zeitlimit. Daher ist
  die vollstaendige Testsuite nicht als bestanden ausgewiesen.

## Grenzen

Diese Runde portiert die Risiko-Trigger, nicht die interne Speicherung bzw.
Ausgabe extrahierter Usernamen und Passwoerter. Die Erkennung beschraenkt sich
auf den vorhandenen TCP-Reassembly-Pfad und die aufgefuehrten Serviceports;
verschluesselte Varianten wie FTPS/SMTPS/POP3S/IMAPS werden nicht als Klartext
behandelt. HTTP-Query-XSS/SQLi via LibInjection, PCRE-RCE, weitere
Protokoll-Risiken, Host-Key-Fingerprints und weitere nDPI-/Netifyd-Funktionen
bleiben offen. Vollstaendige funktionale 1:1-Paritaet ist weiterhin nicht
gegeben.
