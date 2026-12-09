# Paritätsmatrix Go303 – nDPI-HTTP-CONNECT-URL-Aufbau

Go303 gleicht die gespeicherte URL des nDPI-4.6-HTTP_CONNECT-Pfads ab. CONNECT
verwendet als Flow-URL ausschließlich das Request-Target; der Host-Header wird
in diesem Zweig nicht vorangestellt. Der URL-Risikofallback prüft damit bei
CONNECT `..` im Target, nicht `..` ausschließlich im Host.

| Teilbereich | Go303-Abdeckung | Grenze / offener Punkt |
|---|---|---|
| CONNECT-Erkennung für URL-Aufbau | Case-insensitive vollständiges `CONNECT`-Methodentoken; entspricht dem nDPI CONNECT-Erkennungspfad `CONNECT ` | Eigene Protokollstack-/App-ID-Klassifikation `HTTP_CONNECT` wird im Go-Adapter nicht als separates Protokoll ausgegeben |
| Gespeicherte CONNECT-URL | Request-Target allein; Host-Präsenz bleibt notwendige äußere Bedingung; C-String-NUL-Grenze bleibt erhalten | Reassembly/Lifecycle ist weiterhin der vorhandene Go HTTP/1.x-Pfad |
| Traversal-Fallback | `..` im CONNECT-Target setzt `HTTP_SUSPICIOUS_URL`; `..` ausschließlich im Host zählt nicht | LibInjection-XSS/SQLi und optionale PCRE-RCE-Regeln fehlen weiterhin |
| Übrige HTTP-URL-Formen | Normale Origin-form- und absolute `http://`-URL-Zusammensetzung bleibt unverändert | Kein vollständiger nDPI HTTP-Parser, HTTP/2- oder HTTP/3-Frameparser |
| Flow-Metadaten | Der erste gespeicherte CONNECT-URL-Wert ist derselbe Wert wie im Risk-Pfad | Volle originale Extra-Packet- und Flow-State-Maschine bleibt unvollständig |

## Verifikation Go303

- Fokussierte HTTP-Regression (`TestNDPI46HTTP|TestNativeDPIHTTP`): **PASS**.
- CONNECT-URL-Helper und Flow-Integration: **PASS**.
- `go build ./...`, `go vet ./...`, `go mod verify`: **PASS**.
- `go test ./... -run '^$'`: **PASS** (Kompilierung, keine Testausführung).
- Vollständige `go test ./...`-Suite: für Go303 nicht ausgeführt.
- Race-Test: für Go303 nicht ausgeführt.

## nDPI-Referenz

- https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
- https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_utils.c
