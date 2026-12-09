# Paritätsmatrix Go298 – HTTP Binary-Content-Signaturen

Go298 ergänzt die Body-Signaturerkennung aus nDPI 4.6
`ndpi_analyze_content_signature()`: MZ, ELF, Mach-O, Unix-Shebang und Android
Dex. Erkannt wird maximal der erste Acht-Byte-Body-Präfix einer validierten
HTTP-Response mit bekanntem Flow-Host. `.windowsupdate.com` unterdrückt das
`BINARY_APPLICATION_TRANSFER`-Risiko weiterhin.

Die Umsetzung wertet nur Bytes aus, die im aktuellen reassemblierten
HTTP-Response-Buffer nach `\r\n\r\n` vorliegen. nDPIs vollständige
Extra-Packet-/Body-Speicherlebensdauer ist noch nicht nachgebildet. Insbesondere
können später separat eintreffende Body-Signaturbytes und ein im Flow
beibehaltenes früheres `initial_binary_bytes`-Array abweichen.

## Tests und Verifikation

- Signatur-Positiv-/Negativtests, kürzeste Präfixe und Acht-Byte-Grenze: **PASS**.
- Response-/bekannter-Host-Gating, Request-Body-Negativfall,
  Windows-Update-Ausnahme und bidirektionale Flow-Map: **PASS**.
- `go test ./internal/traffic -run 'TestNDPI46HTTP|TestNativeDPIHTTP' -count=1`: **PASS**.
- Derselbe fokussierte Lauf mit `-race`: **PASS**.
- `go build ./...`, `go vet ./...`, `go mod verify`: **PASS**.
- Vollständige Paket-Test-Suite: nicht abgeschlossen.

## Referenz

https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
https://github.com/ntop/nDPI/blob/4.6/src/include/ndpi_typedefs.h

Vollständige HTTP-/nDPI-Parität ist weiterhin nicht erreicht.
