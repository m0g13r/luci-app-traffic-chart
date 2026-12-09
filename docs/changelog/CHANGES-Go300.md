# Go300 – HTTP Numeric-Host-/Zieladress-Abgleich

Go300 ergänzt einen bislang fehlenden Request-Risikopfad aus nDPI 4.6
`ndpi_http_parse_subprotocol()` in `src/lib/protocols/http.c`.

## Verhalten

Wenn nDPI einen `Host:`-Header übernommen hat und das aktuelle Paket IPv4 ist,
versucht die Referenz, vier durch Punkte getrennte Dezimalzahlen aus dem Host zu
lesen (`sscanf("%d.%d.%d.%d", ...)`). Anschließend vergleicht sie
`inet_addr(host)` mit `packet->iph->daddr`. Bei Abweichung setzt sie
`HTTP_SUSPICIOUS_HEADER` (nDPI Bit 14 / Netify-ID 12) zusätzlich zum
`HTTP_NUMERIC_IP_HOST`-Risiko (Bit 12 / Netify-ID 10). Für die Kombination
werden 110 Gesamtpunkte mit 95 Client- und 15 Serverpunkten ausgegeben.

Der Referenzcode schneidet zuvor den Hostnamen am ersten Doppelpunkt ab. Diese
Mutation ist relevant für weitere Flow-Prüfungen: der gespeicherte Host für die
Binary-Transfer-Ausnahme `.windowsupdate.com` ist anschließend ebenfalls ohne
Port. Go300 übernimmt die Port-Abschneidung für den gespeicherten
Subprotocol-Host und prüft den IPv4-Host gegen die aktuelle Paket-Zieladresse.

Der Go-Abgleich deckt kanonische dotted-quad IPv4-Literale ab. Die vollständige
Sondernotation von libc `inet_addr()` (z. B. historische Oktal-/Hex-/Kurzformen)
ist noch nicht portiert und wird nicht durch großzügige Heuristiken ersetzt.
IPv6-Zielpakete werden nicht mit diesem IPv4-Risiko verglichen.

## Paketgrenze von `http_check_content`

Zusätzlich ist die Grenze der nDPI-Bodyprüfung dokumentiert und regressions-
getestet: `ndpi_init_packet()` setzt `packet->http_check_content` bei jedem
Paket erneut auf `0`. Die im Response-Content-Type-Validator gesetzte
Packet-Flag wird daher nicht als Flow-Pending-Zustand in ein späteres TCP-Paket
übertragen. Go behält die Prüfung der ersten vier Bodybytes im selben
reassemblierten Response-Paket bei und erzeugt keinen zusätzlichen
`HTTP_SUSPICIOUS_CONTENT`-Treffer aus einem späteren body-only Paket.

## Regressionen

- numerischer Host stimmt mit IPv4-Zieladresse überein: nur
  `HTTP_NUMERIC_IP_HOST`;
- numerischer Host weicht von IPv4-Zieladresse ab: zusätzlich
  `HTTP_SUSPICIOUS_HEADER`;
- IPv6-Zieladresse wird von diesem IPv4-Abgleich ausgenommen;
- Domain-Host wird nicht als numerischer Host behandelt;
- Flow-Risiko wird in beide Tuple-Richtungen und in die Netify-Risikoliste
  übernommen;
- `Host: download.windowsupdate.com:80` greift nach Port-Abschneidung weiterhin
  in die Binary-Transfer-Ausnahme;
- spätere Bodybytes werden nicht als verzögerte Content-Prüfung behandelt.

## Referenzen

- https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
  (`ndpi_http_parse_subprotocol()`)
- https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_main.c
  (`ndpi_init_packet()`, Zurücksetzen von `http_check_content`)

## Verifikation

- Fokussierte HTTP-Regression (`TestNDPI46HTTP|TestNativeDPIHTTP`): **PASS**.
- Derselbe Lauf mit `-race`: **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go mod verify`: **PASS**.
- Vollständige Paket-Test-Suite: in diesem Inkrement nicht ausgeführt.

## Noch offen

LibInjection 3.9.2 für XSS/SQLi, optionale PCRE-RCE-Regeln und die Priorität
aller URL-Risiken vor `HTTP_SUSPICIOUS_URL`; außerdem die vollständige
HTTP-Extra-Packet-/Body-Stream-Verarbeitung, Legacy-`inet_addr()`-Notation und
HTTP/2-/HTTP/3-Parsing. Go300 beansprucht keine vollständige nDPI-1:1-Parität.
