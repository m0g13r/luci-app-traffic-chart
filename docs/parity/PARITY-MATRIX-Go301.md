# Paritätsmatrix Go301 – musl `inet_addr()` beim HTTP-Host-Abgleich

Go301 ergänzt Go300 um die getrennte nDPI-Logik aus
`ndpi_http_parse_subprotocol()`: erst vier erfolgreiche
`sscanf("%d.%d.%d.%d")`-Konvertierungen, danach Vergleich mit `inet_addr()`.
Die musl-`inet_aton()`-Semantik des damaligen OpenWrt-24.10.6-Referenz-SDKs
mit Basis-0-Komponenten wird nachgebildet. Der historische SDK-Prüfstand
definiert keine Geräte- oder Plattformbindung.

Erfasst werden damit vierteilige Oktalnotationen mit führender Null sowie
Sonderfälle der vierten `%d`-Konvertierung, etwa `192.0.2.0xA`. Ein ungültiges
`inet_addr()`-Ergebnis wird als `INADDR_NONE` (255.255.255.255) behandelt und
nicht ignoriert. Daher kann z. B. `09.0.0.1` bei einem normalen Paket-Ziel ein
`HTTP_SUSPICIOUS_HEADER` auslösen, nicht aber bei Ziel `255.255.255.255`.

Die separate `HTTP_NUMERIC_IP_HOST`-Prüfung bleibt die originale
`inet_ntoa()`-Textgleichheit und wird durch die neuen Formen nicht verbreitert.
Der Vergleich bleibt IPv4-only und verlangt weiterhin vier erfolgreiche
`sscanf`-Konvertierungen; ein- bis dreiteilige `inet_aton()`-Kurzformen fallen
also bereits an der vorherigen nDPI-Bedingung heraus.

## Regressionen und Prüfungen

- Canonical dotted quad, Port und IPv4 Destination: **PASS**.
- Oktalform, ungültiges Oktal, Out-of-range, `INADDR_NONE`/Broadcast:
  **PASS**.
- Suffix nach vierter scanf-Konvertierung, 3-Komponenten-Negativfall und
  Hexwert im vierten Feld: **PASS**.
- Vorzeichen und C-Whitespace-Sonderfälle: **PASS**.
- IPv6-Zielpakete: weiterhin ausgeschlossen (**PASS**).
- Gesamte fokussierte HTTP-Regression: **PASS**.
- `go build ./...`, `go vet ./...`, `go mod verify`: **PASS**.
- Race-Test: nicht innerhalb 300 Sekunden abgeschlossen; **nicht bestanden /
  nicht verifiziert**.
- Vollständige Paket-Test-Suite: nicht ausgeführt.

Referenzen:

- https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
- https://github.com/ifduyue/musl/blob/master/src/network/inet_aton.c
- https://github.com/ifduyue/musl/blob/master/src/network/inet_addr.c
