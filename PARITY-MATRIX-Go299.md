# Paritätsmatrix Go299 – HTTP Suspicious Header

Go299 bildet die zweistufige Erkennung verdächtiger HTTP-Request-Header aus
nDPI 4.6 nach. Der erste Headername-Byte-Switch ist case-sensitiv; die
anschließende `strncasecmp()`-Prüfung ist auf die Headernamenlänge begrenzt.
Damit können kurze Kandidatenpräfixe matchen, während kleingeschriebene
Anfangsbytes und längere Namen nicht matchen. Eingebettete NUL-Bytes folgen der
C-String-Vergleichssemantik der Hilfsprüfung.

## Tests und Verifikation

- Prefix-/Case-/Length-Negativ- und Positivtests: **PASS**.
- C-NUL-Semantiktests: **PASS**.
- Vollständige fokussierte HTTP-Regression (`TestNDPI46HTTP|TestNativeDPIHTTP`):
  **PASS**.
- Derselbe fokussierte Lauf mit `-race`: **PASS**.
- `go build ./...`, `go vet ./...`, `go mod verify`: **PASS**.
- Vollständige Paket-Test-Suite: nicht ausgeführt.

## Referenz

https://github.com/ntop/nDPI/blob/4.6/src/lib/protocols/http.c

Vollständige HTTP-/nDPI-Parität ist weiterhin nicht erreicht.
