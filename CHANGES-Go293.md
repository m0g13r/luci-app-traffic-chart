# Go293 – nDPI-4.6-HTTP-URL-Traversal-Fallback

Go293 portiert den deterministischen Fallback aus `ndpi_validate_url()`:
Wenn die vorherigen Query-Value-Prüfungen kein URL-Risiko liefern und die
gespeicherte HTTP-URL die literale Bytefolge `..` enthält, setzt nDPI
`HTTP_SUSPICIOUS_URL`. Es findet dabei keine Pfadnormalisierung statt.
`%2e%2e`, ein einzelner Punkt oder `.hidden` sind keine Treffer.

Die gespeicherte URL wird entsprechend `check_content_type_and_change_protocol()`
gebildet: Bei Origin-Form wird der vom HTTP-Parser erfasste Hostwert vor das
Request-Target gesetzt; ein absolutes `http://`-Target wird als URL übernommen.
Ohne erfasste Hostzeile oder Request-Target entsteht kein gespeicherter URL-Wert
und diese Prüfung läuft nicht. Die vorhandenen URL-Sonderregeln für PHP,
WebShell und Dot-Path bleiben unabhängig davon bestehen.

Das Risiko ist nDPI Risk-Bit 13 und wird auf Netify Risk-ID 13 abgebildet.
Der vorhandene High-Score-Pfad ergibt 100 Punkte gesamt / 90 Client / 10 Server
und veröffentlicht das Risiko in beiden Tuple-Richtungen.

## Referenz

- nDPI 4.6 `src/lib/ndpi_utils.c`, `ndpi_validate_url()`, insbesondere der
  Fallback `if(rc == NDPI_NO_RISK) { if(strstr(url, "..")) ... }`:
  https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_utils.c
- nDPI 4.6 `src/lib/protocols/http.c`, URL-Aufbau in
  `check_content_type_and_change_protocol()` und Sonderprüfungen in
  `ndpi_check_http_url()`:
  https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c

## Verifikation

- Literal `..` in Pfad, Query, Host und absoluter URL: **PASS**.
- Negativtests für normalen Pfad, einzelnen Punkt, `%2e%2e` und fehlenden Host:
  **PASS**.
- End-to-End: Flow-Risikobit, Forward-/Reverse-DPI-Map, Netify-ID 13 und
  Score 100 / 90 / 10: **PASS**.
- Gezielte HTTP-Tests mit `-race`: **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go mod verify`: **PASS**.
- Vollständige Paket-Test-Suite wurde in diesem Inkrement nicht abgeschlossen
  und wird nicht als bestanden gewertet.

## Noch nicht portiert

Die vorherigen Stufen von `ndpi_validate_url()` verwenden URL-Decoding und
LibInjection für XSS-/SQL-Injection sowie optional PCRE-basierte RCE-Muster.
Diese Erkennungen und ihre Priorität gegenüber dem `..`-Fallback sind in Go293
noch nicht portiert. Der hier portierte Fallback ist daher für URLs mit
Query-Werten, die nDPI bereits als XSS/SQLi/RCE klassifizieren würde, noch
keine vollständige 1:1-Abbildung. HTTP/2 und HTTP/3 bleiben ebenfalls offen.
