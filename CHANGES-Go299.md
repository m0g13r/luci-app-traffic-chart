# Go299 – nDPI HTTP Suspicious-Header-Prefix-Parität

Go299 korrigiert die Behandlung verdächtiger HTTP-Request-Header nach
nDPI 4.6 `ndpi_check_http_header()` / `is_a_suspicious_header()` in
`src/lib/protocols/http.c`.

## Exaktes Verhalten

Die C-Implementierung verwendet zwei Stufen, die zuvor in Go zu einer
exakten, vollständig case-insensitiven Namensgleichheit vereinfacht waren:

1. Ein `switch` prüft das erste Byte des Headernamens case-sensitiv auf
   `A`, `C`, `M`, `O`, `R`, `S`, `T`, `U` oder `X`.
2. Danach vergleicht `strncasecmp()` den Headerzeilenanfang mit dem jeweiligen
   Kandidaten, begrenzt auf die tatsächliche Länge des Namens vor dem `:`.

Daraus folgen Referenz-Eigenheiten: `Ar:` trifft den Kandidaten `Arch`,
`arch:` wird bereits vom ersten Switch-Byte ausgeschlossen und `ArchX:` ist
länger als der Kandidat und trifft nicht. Die Go-Hilfsfunktion bildet außerdem
die relevante ASCII-Casefold- und C-NUL-Terminierung von `strncasecmp()` ab.

## Regressionen

- Kurzes Präfix `Ar:` setzt `HTTP_SUSPICIOUS_HEADER`.
- Kleingeschriebenes erstes Byte `arch:` setzt das Risiko nicht.
- Längerer Name `ArchX:` setzt das Risiko nicht.
- Direkte Tests für eingebettetes NUL nach vollständigem Kandidaten und für
  abweichende Folgebytes.
- Die vorhandenen vollständigen HTTP-Request- und Flow-/Map-Tests bleiben
  Bestandteil des fokussierten Laufs.

## Referenz

https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
(`suspicious_http_header_keys_*`, `is_a_suspicious_header()` und
`ndpi_check_http_header()`).

## Verifikation

- `go test ./internal/traffic -run 'TestNDPI46HTTPRequestRiskChecks|TestNativeDPIHTTP|TestNDPI46HTTP' -count=1`: **PASS**.
- Derselbe fokussierte Lauf mit `-race`: **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go mod verify`: **PASS**.
- Vollständige Paket-Test-Suite: in diesem Inkrement nicht ausgeführt und
  daher nicht als bestanden ausgewiesen.

## Noch offen

LibInjection 3.9.2-XSS-/SQLi und optionale PCRE-RCE-URL-Klassifikation
(einschließlich Vorrang vor `HTTP_SUSPICIOUS_URL`), vollständige
HTTP-Extra-Packet-/Body-Stream-Semantik und HTTP/2-/HTTP/3-Parsing.
Go299 beansprucht keine vollständige nDPI-1:1-Parität.
