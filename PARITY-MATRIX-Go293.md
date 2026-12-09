# Paritätsmatrix Go293 – HTTP-URL-Traversal-Fallback

| Teilbereich | Go293-Verhalten | Referenz / Grenze |
|---|---|---|
| URL-Konstruktion | Hostwert + Origin-Form-Target; absolutes `http://`-Target direkt | nDPI 4.6 `check_content_type_and_change_protocol()` |
| `..`-Fallback | Literale Teilstringsuche in der vollständigen gespeicherten URL | `ndpi_validate_url()`; keine URL-Dekodierung oder Pfadnormalisierung für diesen Fallback |
| Risikobit | `HTTP_SUSPICIOUS_URL`, nDPI Bit 13 / Netify-ID 13 | vorhandene High-Severity-Zuordnung |
| Risk-Score | 100 gesamt / 90 Client / 10 Server | nDPI-4.6-Risk-Scoredefinition |
| Query-Injection | Nicht Bestandteil dieses Inkrements | URL-Decoding, LibInjection XSS/SQLi und optional PCRE-RCE fehlen |
| Transport | Validierte HTTP/1.x-Nachrichten | Kein HTTP/2-/HTTP/3-Port |

## Verifikation Go293

- Positivtests für `..` in Request-Pfad, Query, Host und absoluter URL: **PASS**.
- Negativtests für normale URLs, einzelne Punkte, `%2e%2e` und fehlenden Host:
  **PASS**.
- Flow-State und bidirektionale DPI-Map einschließlich Netify-ID und Score:
  **PASS**.
- Gezielte HTTP-Regression und `-race`: **PASS**.
- `go build ./...`, `go vet ./...`, `go mod verify`: **PASS**.
- Vollständige Paket-Test-Suite: nicht abgeschlossen / nicht als bestanden gewertet.
