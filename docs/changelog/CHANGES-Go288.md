# Go288 – nDPI-HTTP-Clear-Text-Credentials-Risiko

Go288 setzt die eigenständige Go-Portierung ausgewählter Netifyd-/nDPI-
Verhaltensweisen fort. Neu portiert wird die nDPI-4.6-Regel
`NDPI_CLEAR_TEXT_CREDENTIALS` für HTTP-Authorization-Header.

## Referenzverhalten

Die Verhaltensreferenz ist der öffentliche nDPI-4.6-HTTP-Dissector und dessen
HTTP-Headerparser:

- https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
- https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_main.c
- https://github.com/ntop/nDPI/blob/4.6/src/include/ndpi_typedefs.h
- https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-risks.h

`ndpi_parse_packet_line_info()` setzt `authorization_line` nur bei einem
Headerpräfix `Authorization: `; der Headername wird case-insensitiv verglichen,
aber das Leerzeichen nach dem Doppelpunkt ist Teil des Präfixes. Weitere
führende Leerzeichen im Wert werden entfernt. Ein Tabulator oder ein fehlendes
Leerzeichen an dieser Stelle erzeugt keine erkannte `authorization_line`.
Bei mehrfachen passenden Headern überschreibt der zuletzt gelesene Wert den
vorherigen; ein erkannter leerer Wert setzt den Pointer zurück.

Der HTTP-Dissector prüft danach den Wert mit `ndpi_strncasestr()` auf die
Teilstrings `Basic` oder `Digest`, ohne die Schemes zu parsen, den Basic-Wert
zu decodieren oder Digest-Parameter zu validieren. Die Prüfung hat im
Referenzcode keine Request-/Response-Bedingung und wird deshalb auf beiden
HTTP-Nachrichtenseiten angewendet. Andere Header wie `Proxy-Authorization`
werden nicht in `authorization_line` übernommen.

Die nDPI-4.6-Risk-Enum-Position ist `NDPI_CLEAR_TEXT_CREDENTIALS` (Bit 36).
Netify Agent bildet dieses Risiko auf `ND_RISK_CLEAR_TEXT_CREDENTIALS` (ID 3)
ab; das bestehende Go-Risikomodell enthält bereits High-Severity und 100
Gesamtpunkte mit 90 Client-/10 Serverpunkten.

## Go-Implementierung

`native_dpi_text.go` übernimmt die konkrete Präfixerkennung des
HTTP-Headerparsers und die case-insensitive Teilstringsuche für `Basic` und
`Digest`. Der Wert wird pro erkannter Authorization-Zeile aktualisiert, sodass
der letzte passende Header maßgeblich ist. Der Inhalt der Credentials wird
nicht decodiert, extrahiert oder protokolliert.

Bei einem HTTP-Flow, dessen initiale validierte Nachricht bereits ein Risiko
enthält, schreibt `native_dpi.go` den Flow-Risikostand ab Go288 direkt in beide
Tuple-Richtungen. Das ist für Request-Risiken wie Authorization erforderlich;
die vorhandene Response-Extra-Packet-Verarbeitung aktualisiert weiterhin beide
Richtungen bei später erkannten Antwort-Risiken. Die bereits vorhandene
nDPI-/Netify-Risikodefinition wird genutzt; ihre Zuordnung wird zusätzlich mit
einem Score-Regressionstest abgesichert.

Die Erkennung bleibt auf vollständig validierte/reassemblierte HTTP/1.x-
Nachrichten auf den konfigurierten HTTP-Kandidatenports beschränkt. HTTP/2-
Frames, HTTP/3 und nicht validierte Headerfolgen werden nicht durch diese
Ergänzung bewertet. Die Implementierung linkt keine Originalbibliothek und
verwendet kein cgo oder externe Go-Module.

## Tests

`TestNDPI46HTTPAuthorizationCredentialsRisk` prüft Basic, Digest,
case-insensitive Scheme-Marker, Teilstring-Semantik, mehrere führende
Leerzeichen sowie die Response-Seite. Negativfälle decken Bearer,
`Proxy-Authorization`, fremde Header, fehlendes Leerzeichen nach dem
Doppelpunkt, Tabulator nach dem Doppelpunkt und die Überschreibung durch einen
späteren passenden Bearer-Header ab.

`TestNativeDPIHTTPClearTextCredentialsRiskIsFlowScoped` überprüft das
initiale Request-Risiko, die Flow-Bitmap, beide DPI-Map-Richtungen, die Netify-
Risk-ID 3 und den Score 100 / 90 / 10. Die allgemeine Risk-Mapping-Regression
enthält zusätzlich einen direkten Clear-Text-Credentials-Fall.

## Verifikation in diesem Lauf

- Gezielte HTTP-Authorization-, Clear-Text-Credentials-Flow- und
  Risk-Mapping-Tests: **PASS**.
- HTTP-Authorization- und Flow-Integrationstests unter `-race`: **PASS**.
- Ausgewählte HTTP-/DNS-/TLS-/QUIC-/DPI-/Registry-Regression: **PASS**.
- Paketkompilierung aller Pakete (`go test ./... -run '^$'`), `go vet ./...`,
  `go build ./...` und `go mod verify`: **PASS**.
- OpenWrt-Rezeptvalidator, Legacy-/versionierter-Go-Build-Mock,
  R7800-ARMv7-Build-Mock und R7800-SDK-Orchestrierungsmock: **PASS**.
- Statische CGO-freie Cross-Builds für Linux/AMD64, ARM64, ARMv7 und
  MIPSLE/softfloat: **PASS**.

Die vollständige `go test ./... -count=1`-Suite wurde in diesem Lauf nicht vollständig ausgeführt; ein PASS kann daher nicht
bestätigt werden. Ein echter OpenWrt-SDK-/IPK-
Build, eine Routerinstallation und NSS/PPE-Hardwareabnahme wurden nicht
ausgeführt.

## Keine vollständige 1:1-Parität behauptet

Go288 bleibt eine eigenständige Go-Rekonstruktion ausgewählter nDPI-/Netifyd-
Verhaltensweisen. Die vollständige nDPI Detection API, alle Dissectoren,
Risiken, Kategorien und Protokolldatenbanken sowie das originale Netifyd-
Plugin-, Capture-, Conntrack-, Event- und vollständige Multi-Engine-Flowmodell
fehlen noch teilweise oder vollständig.
