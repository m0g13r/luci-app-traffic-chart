# Go292 – nDPI-4.6-Crawler-Marker korrigiert

Go292 korrigiert die in Go291 versehentlich verengte Crawler-/Bot-Markerprüfung.
Der exakte nDPI-4.6-Quelltext (`src/lib/protocols/http.c`,
`ndpi_check_user_agent()`) verwendet die case-sensitiven Teilstrings `+http`
und ` http` – ohne vorgeschriebenen Doppelpunkt. Deshalb lösen auch Werte wie
`+http-version` und ` http-version` das Risiko `HTTP_CRAWLER_BOT` aus.

Die Go-Implementierung verwendet wieder genau diese Teilstrings. `Crawler` und
`Bot` bleiben case-insensitiv. Die separate Prüfung auf `://` und deren
`HTTP_SUSPICIOUS_USER_AGENT`-Risiko bleibt unverändert.

## Referenz

- nDPI 4.6 `src/lib/protocols/http.c`, Zeilen 481–494,
  `ndpi_check_user_agent()`:
  https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c

## Verifikation

- Positivtests für `+http`, ` http`, `Crawler` und `Bot`: **PASS**.
- Tests für `+http-version` und ` http-version`: **PASS** (Marker sind Teilstring-Prüfungen).
- Case-Sensitivity des `+http`-Markers: **PASS**.
- Gezielte HTTP-Tests: **PASS**.
- Gezielte HTTP-Tests mit `-race`: **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go mod verify`: **PASS**.
- Vollständige `go test ./internal/traffic`-Suite nicht erneut vollständig ausgeführt;
  daher keine Aussage über deren Gesamtergebnis.

## Weiterhin offen

Vollständige URL-Validierung (`ndpi_validate_url()`), XSS-/SQL-Injection- und
DGA-URL-Prüfungen, sowie HTTP/2- und HTTP/3-Parität sind nicht Bestandteil
von Go292. Dieses Inkrement korrigiert ausschließlich die belegte
User-Agent-Regel.
