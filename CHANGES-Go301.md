# Go301 – musl-`inet_addr()`-Parität beim HTTP-Host-Abgleich

Go301 erweitert den in Go300 ergänzten Host-/Zieladress-Abgleich aus
`ndpi_http_parse_subprotocol()` anhand der tatsächlich verwendeten OpenWrt-
Libc-Semantik.

## Referenzverhalten

nDPI führt zwei voneinander getrennte Schritte aus:

1. `sscanf(host, "%d.%d.%d.%d", ...)` muss vier Dezimal-Konvertierungen
   durchführen. `%d` überspringt führende C-Whitespace-Zeichen und akzeptiert
   Vorzeichen; die drei literalen Punkte müssen exakt an der jeweiligen Stelle
   stehen. Nach der vierten Konvertierung darf weiterer Text folgen.
2. Danach wird `inet_addr(host)` verglichen. Das für die damalige Referenzprüfung verwendete
   OpenWrt-24.10.6-SDK ist `musl_eabi`; musl `inet_aton()` verwendet
   `strtoul(..., base=0)` und akzeptiert somit die passenden Oktalformen mit
   führender Null. Beim vierten Feld kann eine Hexform wie `0xA` durch die
   vorherige `%d`-Konvertierung trotzdem bis zum `inet_addr()`-Aufruf gelangen.

Wenn `inet_addr()` fehlschlägt, liefert es `INADDR_NONE` (255.255.255.255).
Die Referenz prüft den Rückgabewert dennoch und setzt `HTTP_SUSPICIOUS_HEADER`,
wenn das Paket-Ziel ungleich diesem Wert ist. Bei Ziel 255.255.255.255 bleibt
der Vergleich daher auch für eine ungültige numerische Hostform ohne Treffer.

## Go-Änderung

- Vier `%d`-Konvertierungen samt Whitespace-/Vorzeichen- und Literalpunkt-
  Verhalten werden separat nachgebildet.
- Der nachfolgende musl-`inet_aton()`-Teil bildet die vier Komponenten in
  Basis 0 ab und prüft die Bytebereiche.
- Ungültige Adressen werden auf `INADDR_NONE` abgebildet, statt den Vergleich
  vorzeitig abzubrechen.
- Die bestehende Portabschneidung am ersten Doppelpunkt und die IPv4-only-
  Beschränkung bleiben erhalten.
- Die separate `HTTP_NUMERIC_IP_HOST`-Erkennung bleibt unverändert: sie
  erfordert weiterhin, dass `inet_ntoa(inet_addr(host))` exakt dem Hosttext
  entspricht. Ein Oktalhost kann deshalb den Destination-Mismatch-Risk ohne
  zusätzliches Numeric-IP-Risk auslösen.

## Regressionen

Abgedeckt sind kanonische Treffer/Übereinstimmungen, die äquivalente Oktalform,
ungültige Oktal- und Out-of-range-Komponenten, `INADDR_NONE` gegen die
Broadcast-Zieladresse, vier erfolgreiche `%d`-Konvertierungen mit
nachfolgendem Suffix, nur drei Komponenten, ein hexadezimales viertes Feld,
Vorzeichen, führende Leerzeichen und Leerzeichen nach einem Punkt sowie
IPv6-Zielpakete.

Eine native `sscanf()`/`inet_addr()`-Probe des Build-Hosts bestätigt die
scanf-Konvertierungsgrenzen und die dokumentierten Oktal-/Hex-/Fehlerfälle;
die Go-Implementierung für die Ziel-Libc folgt musls `inet_aton()`-Algorithmus.

## Verifikation

- `TestNDPI46HTTPNumericHostMismatch` und Flow-Integration: **PASS**.
- Gesamte fokussierte HTTP-Regression (`TestNDPI46HTTP|TestNativeDPIHTTP`):
  **PASS**.
- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- `go mod verify`: **PASS**.
- Race-Lauf: im 300-Sekunden-Zeitfenster nicht abgeschlossen; **nicht als PASS
  gewertet**.
- Vollständige Paket-Test-Suite: nicht ausgeführt.

## Referenzen

- nDPI 4.6 `src/lib/protocols/http.c`, `ndpi_http_parse_subprotocol()`:
  https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c
- OpenWrt-24.10.6-SDK mit musl-EABI als damalige Libc-Referenz. Das war ein
  früher Prüfstand und definiert keine Geräte- oder Plattformbindung.
- musl `inet_aton()`:
  https://github.com/ifduyue/musl/blob/master/src/network/inet_aton.c
- musl `inet_addr()`:
  https://github.com/ifduyue/musl/blob/master/src/network/inet_addr.c

## Noch offen

LibInjection 3.9.2 für XSS/SQLi, die optionale PCRE-RCE-Regeln und die
Prioritätsreihenfolge der URL-Risiken sowie die vollständige nDPI-HTTP-Parser-,
Extra-Packet- und TCP-Reassembly-Lebensdauer. Go301 ist weiterhin ein
inkrementeller Teilport und keine vollständige nDPI-1:1-Parität.
