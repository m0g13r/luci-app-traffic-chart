# Go289 – nDPI 4.6 HTTP Hostname-Validierung

Go289 ergänzt die native Go-HTTP-Risikoprüfung um die `Host:`-Validierung aus
nDPI 4.6. Referenzstellen:

- `src/lib/ndpi_main.c`: Host-Header-Erkennung und Aufruf von
  `ndpi_hostname_sni_set()` / `ndpi_is_valid_hostname()`.
- `src/lib/ndpi_utils.c`: `ndpi_is_valid_hostname()` sowie die Hostname-
  Normalisierung mit abschließender 255-Byte-Kopie und ASCII-Kleinschreibung.
- `src/include/ndpi_typedefs.h`: Positionen `NDPI_INVALID_CHARACTERS` (39)
  und `NDPI_POSSIBLE_EXPLOIT` (40).
- Netify Agent 4.5.13 `include/nd-risks.h`: Abbildung auf Netify-Risk-IDs 15
  und 20.

Die unabhängige Implementierung bildet das Parserverhalten bytegenau im
relevanten Bereich nach: `Host:` wird ohne Beachtung der Groß-/Kleinschreibung
erkannt, aber nur wenn die Zeile länger als sechs Bytes ist. Nach dem
Doppelpunkt wird genau ein ASCII-Leerzeichen übersprungen; zusätzliche oder
nachgestellte Leerzeichen sowie Tabs werden nicht getrimmt. Der gespeicherte
Hostname wird auf die letzten 255 Bytes gekürzt und ASCII-kleingeschrieben.

`ndpi_is_valid_hostname()` akzeptiert ASCII-Buchstaben und Ziffern sowie
`.`, `-`, `_` und `:`. Andere Satzzeichen, Whitespace, Steuerzeichen und
Nicht-ASCII-Bytes werden als ungültig behandelt. Ein ungültiger, nichtleerer
Host setzt beide Risiken `INVALID_CHARACTERS` (nDPI Bit 39 / Netify-ID 15)
und `POSSIBLE_EXPLOIT` (nDPI Bit 40 / Netify-ID 20). Die Referenz prüft den
geparsten Host unabhängig von der Paket-Richtung; daher werden auch Response-
Header mit einem Host-Feld geprüft.

Die Tests sichern Positiv- und Negativfälle ab: gültige Host-Zeichen,
Satzzeichen, Slash, eingebettetes Tab, nicht-ASCII, ein oder mehrere führende
Leerzeichen, nachgestellte Leerzeichen, `Host:` ohne Space, kurze Hostwerte,
Response-Host-Felder und Normalisierung langer Werte. Ein Integrationstest
prüft beide DPI-Map-Tupelrichtungen und die Netify-Risk-IDs.

## Verifikation

- `go test ./internal/traffic -run 'TestNDPI46HTTPRequestRiskChecks|TestNDPI46HTTPHostnameValidationMatchesNDPI46|TestNativeDPIHTTPInvalidHostnameRiskReachesDPIMap|TestNativeDPIHTTPRiskBitsReachDPIMapAndFlowMetadata|TestNDPI46HTTPAuthorizationCredentialsRisk'`: **PASS**.
- HTTP-Hostname- und Flow-Integration mit `-race`: **PASS**.
- Ausgewählte HTTP-/DNS-/TLS-/QUIC-/DPI-Regression: **PASS**.
- `go test ./... -run '^$' -count=1`: Paketkompilierung **PASS**.
- `go vet ./...`, `go build ./...`, `go mod verify`: **PASS**.
- OpenWrt-Rezeptvalidator sowie Legacy-/versionierter-Go- und R7800-ARMv7-
  Build-Mocks: **PASS**; R7800-SDK-Orchestrierungsmock: **PASS**.
- Statische CGO-freie Cross-Builds: Linux/AMD64, ARM64, ARMv7 und
  MIPSLE/softfloat: **PASS**.

Die vollständige `go test ./...`-Suite wurde in Go289 nicht vollständig
abgeschlossen bzw. nicht als bestanden gewertet. Ein echter OpenWrt-SDK-/IPK-
Build und die Router-/NSS-/PPE-Hardwareabnahme wurden nicht ausgeführt.
