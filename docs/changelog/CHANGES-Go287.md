# Go287 – nDPI HTTP-Suspicious-Content aus Body-Präfixen

Go287 setzt die eigenständige Go-Portierung ausgewählter Netifyd-/nDPI-
Verhaltensweisen fort. Neu portiert wird die nDPI-4.6-Regel
`NDPI_HTTP_SUSPICIOUS_CONTENT` aus dem HTTP-Dissector.

## Referenzverhalten

Verhaltensreferenz ist der öffentliche nDPI-4.6-HTTP-Dissector:

- https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
- https://github.com/ntop/nDPI/blob/4.6/src/include/ndpi_typedefs.h
- https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-risks.h

Der Aufruf erfolgt ausschließlich für den ersten gespeicherten Response-
`Content-Type`: `check_content_type_and_change_protocol()` speichert den
Request-Content-Type separat und ruft `ndpi_http_check_content()` nur auf der
Antwortseite auf. Zudem muss der Content-Type-Wert länger als
`sizeof("application")` (12 Bytes) sein. `ndpi_http_check_content()` ruft für
die betreffenden Fälle `ndpi_validate_http_content()` auf. Diese Funktion
sucht im aktuellen
HTTP-Payload den `\r\n\r\n`-Headerterminator und akzeptiert die
Content-Type-Marker `text/`, `/json` oder `x-www-form-urlencoded` (mit
case-sensitiver Teilstringsuche). Erst wenn mindestens vier Body-Bytes
verfügbar sind, werden die ersten vier Zeichen geprüft. Als druckbar gelten
`isprint()`-Zeichen sowie Tab, CR und LF. Ein nicht druckbares Byte setzt
`HTTP_SUSPICIOUS_CONTENT`, außer wenn die vier Bytes exakt der gzip-Magic
`1f 8b 08 00` entsprechen. Der Rest des Bodys wird nicht bewertet.

Die Netify-Referenz bildet `NDPI_HTTP_SUSPICIOUS_CONTENT` auf
`ND_RISK_HTTP_SUSPICIOUS_CONTENT` (ID 11) ab. Im bestehenden Go-Risk-Mapping
ist das High-Severity-Risiko mit 100 Gesamtpunkten (90 Client / 10 Server)
bereits angelegt.

## Go-Implementierung

`native_dpi_text.go` sammelt den `Content-Type`-Header in der bereits
validierten HTTP/1.x-Nachricht. `ndpi46HTTPContentRiskBits()` wird nur bei
HTTP-Antworten und nur für Content-Type-Werte mit mehr als zwölf Bytes
aufgerufen. Die Funktion begrenzt die Prüfung auf den aktuellen
Nachrichtenpuffer, die drei Referenzmarker und genau die ersten vier
Body-Bytes. Sie erhält die case-sensitive Markerprüfung, die Ausnahmen für
Tab/CR/LF und das exakte gzip-Kennzeichen. Der ermittelte Risk-Bit wird in den
vorhandenen HTTP-Flow-Zustand aufgenommen und vom bereits portierten
Response-Extra-Packet-Pfad nach der initialen Request-Klassifikation in beide
Tuple-Richtungen geschrieben.

Die Umsetzung puffert keinen vollständigen HTTP-Body, dekodiert weder gzip noch
andere Content-Encoding-Formate und behauptet keine vollständige nDPI-HTTP-
Parität. Sie enthält weiterhin keine nDPI-/Netify-Originalbibliothek und
verwendet kein cgo oder externe Go-Module.

## Tests

`internal/traffic/ndpi_risks_test.go` prüft: unlesbare JSON-, Form- und
Textmarker-Präfixe, druckbaren JSON-Inhalt einschließlich Tab/CR/LF, die
gzip-Ausnahme, weniger als vier
Body-Bytes, nicht passende/zu kurze Content-Type-Werte, case-sensitive Marker
und die Negativregel für binäre Request-Bodies. Ein Flow-Integrationstest
klassifiziert zunächst den Request, wertet anschließend die Response aus und
prüft Risk-Bitmap, beide DPI-Map-Richtungen sowie Netify
Risk-ID und Score.

## Geänderte Dateien

- `go/internal/traffic/native_dpi_text.go`: Content-Type-Erfassung und
  nDPI-4.6-kompatible Vier-Byte-Präfixregel.
- `go/internal/traffic/ndpi_risks_test.go`: Positiv-/Negativ- und
  bidirektionaler Flow-Metadaten-Test.
- `README.md`, `go/README.md`, OpenWrt-Paket-README und Paritätsmatrix:
  aktueller Go287-Stand und dokumentierte Portierungsgrenze.
- `VERSION`, OpenWrt-Paketrecipe und Validierungsscript: Go287 / Package 287.
- OpenWrt-Mocktests: erwartete Go287-Build-Verzeichnisse und IPK-Dateinamen.
- nDPI-Design-Reference-Notices: zusätzliche HTTP-Risikoregel referenziert.

## Verifikation in diesem Lauf

Die HTTP-Positiv-/Negativtests, ihr Flow-Integrationstest (einschließlich
beider Flow-Richtungen) und die beiden HTTP-Tests unter `-race` sind erfolgreich.
Auch die ausgewählte DPI-/DNS-/TLS-/QUIC-Regression, Paketkompilierung,
`go vet`, `go build`, `go mod verify`, Paketvalidator, OpenWrt-Build-Mocks und
R7800-SDK-Orchestrierungsmock sind erfolgreich. Statische CGO-freie Builds für
Linux/AMD64, ARM64, ARMv7 und MIPSLE/softfloat sind erfolgreich.

Die vollständige `go test ./... -count=1`-Suite wurde in Go287 nicht wiederholt;
beim vorigen Go286-Baseline-Lauf erreichte sie nach 300 s das Zeitlimit, wobei
`internal/traffic` nicht vollständig abgeschlossen wurde. Ein echter
OpenWrt-SDK-/IPK-Build, Routerinstallation und NSS/PPE-Hardwareabnahme werden
nicht durch Mocks ersetzt.

## Keine vollständige 1:1-Parität behauptet

Go287 bleibt eine eigenständige Go-Rekonstruktion ausgewählter nDPI-/Netifyd-
Verhaltensweisen. Die vollständige nDPI Detection API, alle Dissectoren,
Risiken, Kategorien und Protokolldatenbanken sowie das originale Netifyd-
Plugin-, Capture-, Conntrack-, Event- und vollständige Multi-Engine-Flowmodell
fehlen noch teilweise oder vollständig.
