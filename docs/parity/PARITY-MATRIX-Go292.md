# Paritätsmatrix Go292 – HTTP User-Agent Crawler-Marker

| Teilbereich | Go292-Verhalten | Referenz / Test |
|---|---|---|
| `+http` | Case-sensitiver Teilstring; Doppelpunkt nicht erforderlich | nDPI 4.6 `ndpi_check_user_agent()` |
| ` http` | Case-sensitiver Teilstring; Doppelpunkt nicht erforderlich | nDPI 4.6 `ndpi_check_user_agent()` |
| `Crawler` / `Bot` | Case-insensitive Teilstringsuche | `ndpi_strncasestr()` |
| Marker-Großschreibung | `+HTTP` allein löst den Marker nicht aus | Positiv-/Negativtest |
| Unabhängige UA-Prüfungen | `://`-Scheme-Prüfung bleibt separat | Regressionstest |
| Weiterhin offen | `ndpi_validate_url()`, XSS-/SQL-Injection-/DGA-Prüfungen, HTTP/2, HTTP/3 | Nicht Bestandteil dieses Inkrements |

## Verifikation Go292

- `TestNDPI46HTTPCrawlerBotURLMarkersMatchNDPI46`: **PASS**.
- Gezielte HTTP-Tests und dieselbe Testgruppe mit `-race`: **PASS**.
- `go build ./...`, `go vet ./...`, `go mod verify`: **PASS**.
- Vollständige Paket-Testsuite nicht abgeschlossen / nicht als bestanden gewertet.
