# Go296 – nDPI-4.6-WordPress-Exploit-Risiko bei HTTP-Fehlerantworten

Go296 portiert den flow-gebundenen WordPress-Sonderfall aus
`ndpi_check_http_tcp()` in `src/lib/protocols/http.c`. Bei einer HTTP-Response
mit Statuscode 400 bis 509 setzt nDPI zusätzlich `POSSIBLE_EXPLOIT`, wenn die
zuvor im Flow gespeicherte erste Request-Methode und URL eine der beiden
Bedingungen erfüllen:

- Methode `POST` und der Pfad ab dem ersten `/` beginnt case-sensitiv mit
  `/wp-admin/`.
- Methode `GET` und der Pfad ab dem ersten `/` beginnt case-sensitiv mit
  `/wp-content/uploads/`.

Die Request-Methode wird mit der ungewöhnlichen nDPI-4.6-Semantik aus
`ndpi_http_str2method()` normalisiert: mindestens drei Bytes, Entscheidung
über das erste Byte (bei `P` das zweite Byte), nicht über einen vollständigen
Methodenvergleich. Der erste erfolgreich zusammengesetzte Flow-URL-Wert wird
wie im nDPI-Dissector beibehalten; absolute `http://`-Targets bleiben absolut.

## Regressionen

- Positive Fälle: `POST /wp-admin/...` + 403, `GET /wp-content/uploads/...`
  + 404 sowie Statusgrenzen 400 und 509.
- Negative Fälle: Status 399 und 510, Methode/Pfad-Kombinationen, fehlender
  abschließender Slash, case-sensitiver Pfad, absolute URL und unbekannte
  Methode.
- Request-Metadaten: Origin-Form, absolute Form, fehlender Host, kurze
  Host-Zeile und C-Parser-spezifische Methodennormalisierung.
- Flow-Test: Request und Response in entgegengesetzter Richtung; Risiko-Bits
  und Netify-Risk-IDs werden in beiden Tuple-Richtungen gespeichert.

## Referenz

- nDPI 4.6 `src/lib/protocols/http.c`, `ndpi_check_http_tcp()`:
  https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
- nDPI 4.6 `src/lib/ndpi_utils.c`, `ndpi_http_str2method()`:
  https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_utils.c

## Verifikation

- Fokussierte HTTP-Regressionen: **PASS**.
- Fokussierte HTTP-Regressionen mit Race Detector: **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go mod verify`: **PASS**.
- Vollständige Paket-Test-Suite: in diesem Inkrement nicht abgeschlossen und
  daher nicht als bestanden ausgewiesen.

## Noch offen

LibInjection-XSS-/SQLi und optionale PCRE-RCE-URL-Klassifikation sowie ihre
Priorität vor `HTTP_SUSPICIOUS_URL`; weitere HTTP-/HTTP2-Details sind ebenfalls
noch nicht vollständig portiert. Go296 ist ein weiterer inkrementeller
Paritätsschritt und beansprucht keine vollständige nDPI-1:1-Parität.
