# Paritätsmatrix Go290 – HTTP Missing-User-Agent

Go290 portiert den nDPI-4.6-Aufrufpfad für `HTTP_SUSPICIOUS_USER_AGENT` bei
fehlenden/leerem User-Agent-Metadaten.

| Teilbereich | Go290-Verhalten | Grenze / Nachweis |
|---|---|---|
| Auslöser | Risiko nur aus `ndpi_validate_http_content()`-Aufrufpfad | Kein pauschales Risiko für jede HTTP-Response |
| Content-Type-Länge | Suffix ab Offset `sizeof("application")`; nur wenn Gesamtlänge größer als 12 und Suffix länger als 3 Bytes | Entspricht `ndpi_http_check_content()` |
| MIME-Ausnahmen | MPEG case-insensitiv; Download-/Binary-Ausnahmen mit nDPI-4.6-First-Byte-Switch und begrenztem Case-Insensitive-Vergleich | Tests für MPEG, `application/octet-stream` und Groß-/Kleinschreibung |
| Flow User-Agent | Validierter User-Agent wird flow-scoped gespeichert und in späteren Responses wiederverwendet | Request-UA vorhanden verhindert False Positive; fehlender UA wird bei passender Response erkannt |
| Risikoausgabe | nDPI `HTTP_SUSPICIOUS_USER_AGENT` wird über vorhandenes Risk-Mapping ausgegeben | Keine Änderung an Netify-ID-/Scoredefinition |
| Weiterhin offen | Vollständige nDPI HTTP URL-Validierung, XSS-/SQL-Injection-/Suspicious-URL-Regeln, Binary-Transfer-/MIME-/Attachment-Analyse, HTTP/2 und HTTP/3 | Nicht Bestandteil dieses Inkrements |

## Referenz

- nDPI 4.6 `src/lib/protocols/http.c`:
  `ndpi_http_check_content()` und `ndpi_validate_http_content()`
  (https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c)

## Verifikation Go290

- `TestNDPI46HTTPMissingUserAgentContentValidationGate`: **PASS**.
- `TestNativeDPIHTTPMissingUserAgentRiskAccumulatesAcrossFlow`: **PASS**.
- Bestehende HTTP-Risk- und Flow-Integrationstests: **PASS**.
- Neue Race-Testgruppe nicht abgeschlossen (Zeitlimit); keine PASS-Aussage.
- Vollständige Testsuite und Hardware-/OpenWrt-Abnahme offen.
