# Paritätsmatrix Go289 – HTTP Hostname-Risiken

Go289 ergänzt die nDPI-4.6-HTTP-Hostnamevalidierung in eigenständigem Go.
Ungültige, vom nDPI-HTTP-Parser übernommene `Host:`-Werte setzen beide Risiken
`INVALID_CHARACTERS` und `POSSIBLE_EXPLOIT`. Die Parser-Eigenheiten und
Normalisierung werden durch Wire-Tests abgedeckt.

| Teilbereich | Go289-Verhalten | Grenze / Nachweis |
|---|---|---|
| Host-Header-Erkennung | Case-insensitives `Host:`; Erkennung nur bei Zeilenlänge >6 Bytes | Referenz `ndpi_parse_packet_line_info()` in nDPI 4.6 `src/lib/ndpi_main.c` |
| Whitespace-Semantik | Überspringt genau ein ASCII-Space nach `:`; trimmt weder weitere führende Spaces noch trailing Spaces; Tab nach `:` bleibt Teil des Hosts | Tests zu `Host:  x`, `Host: example ` und `Host:\texample` |
| Flow-Hostname | Behält die letzten 255 Bytes und lowercased ASCII-Zeichen | Unabhängige Reimplementierung von `ndpi_hostname_sni_set()` |
| Gültigkeitsregel | Erlaubt ASCII-Buchstaben/Ziffern sowie `.`, `-`, `_`, `:`; lehnt andere Satzzeichen, Whitespace, Controls und Nicht-ASCII ab | nDPI 4.6 `ndpi_is_valid_hostname()` in `src/lib/ndpi_utils.c` |
| Risiken | Ungültiger nichtleerer Host setzt `INVALID_CHARACTERS` (nDPI Bit 39 / Netify-ID 15) und `POSSIBLE_EXPLOIT` (Bit 40 / ID 20) | Beide Netify-Risiken und DPI-Map-Ausgabe werden getestet |
| Richtung | Request- und Response-Hostfelder werden geprüft | Referenz-Call-Site hat keine Request-only-Bedingung |
| Flow-Ausgabe | Risk-Bitmap wird in Forward- und Reverse-Tuple publiziert | Integrationstest `TestNativeDPIHTTPInvalidHostnameRiskReachesDPIMap` |
| Nicht implementierte Bereiche | Kein vollständiger nDPI HTTP/2-, HTTP/3- oder Body-Parser; keine nDPI Host-/Risk-Exception-Tables | In der Paritätsmatrix als verbleibende Differenz geführt |

## Referenzen

- nDPI 4.6 HTTP-Parser: https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_main.c
- nDPI 4.6 Hostname-Validator: https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_utils.c
- nDPI 4.6 Risk-IDs: https://github.com/ntop/nDPI/blob/4.6/src/include/ndpi_typedefs.h
- Netify Agent 4.5.13 Risk-Mapping: https://github.com/Open-Core-Initiative/netify-agent/blob/4.5.13-final/include/nd-risks.h

## Verifikation Go289

- HTTP-Hostname-Positiv-/Negativtests einschließlich Header-Whitespace,
  unzulässiger Satzzeichen, Tab, Nicht-ASCII, Request/Response und 255-Byte-
  Normalisierung: **PASS**.
- Integrationstest für die beiden nDPI-Risk-Bits, beide DPI-Map-Richtungen und
  Netify-Risk-IDs 15 und 20: **PASS**.
- Gezielte HTTP-Regression und Race-Tests: **PASS**.
- Paketkompilierung, `go vet`, `go build`, `go mod verify`: **PASS**.
- OpenWrt-Rezeptvalidator, Legacy-/versionierter-Go-Mocks, R7800-ARMv7-
  Mock und SDK-Orchestrierungsmock: **PASS**.
- CGO-freie statische Linux-Cross-Builds für AMD64, ARM64, ARMv7 und
  MIPSLE/softfloat: **PASS**.

Die vollständige `go test ./...`-Suite wurde nicht vollständig abgeschlossen
bzw. nicht als bestanden gewertet. Ein echter OpenWrt-SDK-/IPK-Build und die
Router-/NSS-/PPE-Hardwareabnahme wurden nicht ausgeführt.
