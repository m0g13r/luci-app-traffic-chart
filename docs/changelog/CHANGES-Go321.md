# Go321 – Telnet-Klartext-Credentials aus nDPI 4.6

Go321 ergänzt den generischen TCP-Telnet-Dissector aus nDPI 4.6. Die
initiale Erkennung bildet die IAC-Prüfung (`search_iac`) und den dreistufigen
Erkennungszustand ab; sie ist nicht auf TCP/23 beschränkt. Der nDPI-
Erkennungszeitraum endet ohne Treffer nach sechs Payload-Paketen, bei einem
bereits begonnenen IAC-Muster erst nach zwölf.

Nach erfolgreicher Erkennung bleibt der Flow für den separaten
`search_telnet_again()`-Callback aktiv. Bis zu 64 weitere Payload-Pakete
werden auf `login:`- und `password:`-Prompts sowie Client-Antworten geprüft.
Die Prompt-Präfixe sind ASCII-case-insensitive und unterliegen den
Referenzlängengrenzen (`login:` bei mehr als 6 Bytes, `password:` bei mehr als
9 Bytes). Username- und Passwortbytes werden nur aus der ursprünglichen
Clientrichtung übernommen; nicht druckbare Usernamebytes werden wie in nDPI
zu `?`, und abschließendes CR/LF wird bei der Username-Erfassung übersprungen.
Ein erkanntes Username-Zeilenende und ein nachfolgend abgeschlossenes
Passwort setzen `CLEAR_TEXT_CREDENTIALS`. Das Passwortende beendet den
Extra-Paket-Callback; eine Username-Erkennung allein beendet ihn nicht.

Die Netify-App-ID und nDPI-Dissector-ID sind beide `77` (`TELNET`). Die
Risiko-Bits werden in beiden Tuple-Richtungen von `dpi.map` persistiert. Wie
bei den vorherigen Credential-Portierungen werden nur Risiko-Bits gesetzt;
Username und Passwort werden nicht exportiert.

Zusätzlich ist die generische IRC-Risikoprüfung gegen einen Dispatcher-Konflikt
abgesichert: Ein vor der Protokollklassifikation beobachtetes IRC-`USER`-Risiko
wird im Flow akkumuliert, darf aber die nachfolgende Erkennung eines
portgebundenen Protokolls (insbesondere FTP auf TCP/21) nicht vorzeitig
abbrechen. Die IRC-Risikobits bleiben bis zur Klassifikation erhalten und
werden anschließend zusammen mit der Flow-Klassifikation publiziert.

## Verifikation

Erfolgreich: Telnet-IAC-/Zeitfenster-/Prompt-/Richtungsregressionen,
Ende-zu-Ende-Erkennung auf einem Nicht-Standardport, beide `dpi.map`-
Richtungen, Netify-ID-/Policy-Tests, `go build ./...`, `go vet ./...`,
Testkompilierung sowie OpenWrt-Rezeptprüfung und SDK-Skript-Mock. Der SDK-Mock
ist kein echter SDK-/IPK-Build. Die vollständige `go test ./...`-Suite wurde in
dieser Runde nicht erneut ausgeführt; die Testkompilierung aller Pakete ist
separat bestätigt. Frühere Vollsuite-Läufe hatten das 300-Sekunden-Limit
überschritten. Ein Router-/Hardwaretest wurde nicht durchgeführt.

## Weiter offene Paritätsbereiche

HTTP-Query-SQLi (LibInjection 3.9.2-Fingerprintdatenbank und Whitelist),
optionale PCRE-RCE-Regeln, HTTP-Passwort-Formfelder sowie Credential-
Metadatenexport bleiben offen. Go321 ist ein weiterer
Zwischenstand und beansprucht keine vollständige funktionale 1:1-Parität.

## Referenzen

- nDPI 4.6 `src/lib/protocols/telnet.c`
- nDPI 4.6 `src/include/ndpi_typedefs.h` (Telnet-Flowzustand und 32-Byte-Felder)
- nDPI 4.6 `src/include/ndpi_protocol_ids.h` (Dissector-ID 77)
- Netify Agent `include/nd-protos.h` (App-ID 77)
