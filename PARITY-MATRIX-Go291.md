# Paritätsmatrix Go291 – HTTP User-Agent Crawler-Marker

| Teilbereich | Go291-Verhalten | Grenze / Nachweis |
|---|---|---|
| Crawler-Marker `+http:` | Case-sensitiver Teilstring, inklusive Doppelpunkt | nDPI 4.6 `ndpi_check_user_agent()` |
| Crawler-Marker ` http:` | Case-sensitiver Teilstring, inklusive Doppelpunkt | nDPI 4.6 `ndpi_check_user_agent()` |
| Ähnliche Marker | `+http-version` und ` http-version` lösen kein `HTTP_CRAWLER_BOT` aus | Positiv-/Negativtests |
| `Crawler` / `Bot` | Weiterhin case-insensitive | Entspricht `ndpi_strncasestr()` |
| Unabhängige UA-Prüfungen | `://`-Scheme-Prüfung und `HTTP_SUSPICIOUS_USER_AGENT` bleiben separat aktiv | Kein unbeabsichtigtes Entfernen anderer UA-Risiken |
| Weiterhin offen | Vollständige nDPI URL-Validierung, XSS-/SQL-Injection-/DGA-Prüfungen, HTTP/2 und HTTP/3 | Nicht Bestandteil dieses Inkrements |

## Verifikation Go291

- `TestNDPI46HTTPCrawlerBotURLMarkersMatchNDPI46`: **PASS**.
- Gezielte HTTP-Tests: **PASS**.
- Dieselbe gezielte Testgruppe mit `-race`: **PASS**.
- Vollständige `go test ./internal/traffic`-Ausführung nicht abgeschlossen.
