# Go322 – IRC-Credential-Risiko aus nDPI 4.6

Go322 ergaenzt den generischen TCP-IRC-Dissector um den nDPI-4.6-Klartext-
Credential-Trigger. Ein passendes IRC-Kommando-Payload (USER, NICK, PASS,
PONG, PING, JOIN, MODE, NOTICE, PRIVMSG oder VERSION; bei Prefix `:` auch
NOTICE/PRIVMSG innerhalb der ersten beiden Zeilen) kann das Risk-Bit
`CLEAR_TEXT_CREDENTIALS` setzen, sobald im Payload die case-sensitive
Teilzeichenfolge `USER ` gefunden wird. Die Suche endet am ersten NUL wie bei
der C-String-Referenz. Das Risiko darf vor der endgueltigen IRC-Klassifizierung
entstehen und wird bis zur spaeteren Klassifizierung im Flowzustand behalten.

Die initiale IRC-Zustandsmaschine wird mit den drei aufeinanderfolgenden
Kommando-Payloads (Stage 0 -> 1 -> 2 -> IRC) sowie der nDPI-Grenze von zehn
Payload-Paketen abgebildet. Sieben CRLF-/LF-zeilen mit `:`-Praefix koennen IRC
unabhaengig von Kommandostages klassifizieren. Die generische Erkennung ist
nicht auf TCP/6667 beschraenkt. Netify-App-ID und nDPI-Dissector-ID sind beide
65; Risk-Bits werden in beide Tuple-Richtungen der `dpi.map` geschrieben.

Ein Regressionstest deckte eine wichtige Dissektor-Interaktion auf: nDPI kann
auf einem FTP-`USER`-Paket gleichzeitig einen IRC-Credential-Hinweis erzeugen
und FTP erkennen. Der Go-Adapter darf deshalb ein fruehes IRC-Risiko nicht als
Grund verwenden, die service-portbasierte FTP-/Mail-Erkennung abzubrechen.
Fruehe Risk-Bits werden nun ueber alle Rueckgabepfade erhalten, waehrend
weitere Dissektoren dasselbe Paket weiter pruefen.

## Verifikation

Erfolgreich: IRC-Trigger-/Stage-/Colon-Line-/Paketfenster-Regressionen,
Ende-zu-Ende-Erkennung auf einem Nicht-Standardport, beide `dpi.map`-
Richtungen, Netify-ID-/Policy-Abbildung, bestehende FTP-Mail-Credential-
Regression, native DPI/RSH/Telnet-Regressionen, `go build ./...`, `go vet ./...` und die fokussierte native DPI-/IRC-/Mail-
Regression. Die vollstaendige `go test ./...`-Suite ueberschritt das 300-
Sekunden-Limit und gilt nicht als bestanden. Auch ein erneuter
Testkompilierungslauf fuer alle Testpakete ueberschritt das Zeitlimit; die
fokussierten Testpakete wurden erfolgreich gebaut und ausgefuehrt.
OpenWrt-Rezeptpruefung und SDK-Skript-Mock bestanden; der Mock erzeugte zwei
simulierte IPKs fuer OpenWrt 24.10.6, ist aber kein echter SDK-/IPK-Compiler-
oder Hardwaretest. Ein Router-/Hardwaretest wurde nicht durchgefuehrt.

## Grenzen

Dies ist der IRC-Credential-Trigger und ein begrenzter Teil der initialen
Plaintext-Erkennung, kein vollstaendiger Port des gesamten nDPI-IRC-Dissektors.
Die SSL-Fast-Detection, Web-IRC-Erkennung und vollstaendige DCC-/Nachrichten-
Erkennung sind nicht Teil dieses Schritts. SQLi-Fingerprinting (LibInjection-
Signaturdatenbank), optionale PCRE-RCE-Regeln, HTTP-Passwort-Formfelder und
Credential-Metadatenexport bleiben offen. Vollstaendige funktionale 1:1-
Paritaet ist weiterhin nicht erreicht.

## Referenzen

- nDPI 4.6 `src/lib/protocols/irc.c`
- nDPI 4.6 `src/include/ndpi_protocol_ids.h` (IRC-Dissector-ID 65)
- Netify Agent `include/nd-protos.h` (IRC-App-ID 65)
