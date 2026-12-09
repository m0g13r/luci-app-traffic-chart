# Go319 – HTTP-Query-XSS aus nDPI 4.6

Go319 setzt die HTTP-URL-Validierung des nDPI-4.6-Referenzstands fort. Die
Query-Parameter werden jetzt nach dem Verhalten von `ndpi_validate_url()`
extrahiert und byteorientiert dekodiert. Dekodierte Werte laufen durch einen
LibInjection-kompatiblen XSS-/HTML5-Parser, dessen Regeln an die in nDPI 4.6
eingebettete C-Version angepasst wurden.

## Runtime-Implementierung

- Query-Extraktion: Suche nach dem ersten `?`, `&`-Tokenisierung, keine
  Auswertung des Schluesseltexts, Abbruch am ersten Parameter-Token ohne `=`
  und Trennung am ersten `=`.
- URL-Decodierung: `%HH` wird byteweise dekodiert, `+` wird zu Space. Ein
  ungueltiges Prozent-Triplet verwirft den jeweiligen Parameterwert. Ein
  eingebettetes NUL begrenzt die nachfolgenden C-String-Operationen.
- XSS: HTML5-Tokenisierung in DataState und den vier Attributwert-Kontexten;
  Erkennung von BLACKTAG/BLACKATTR, beliebigen `on*`-Attributen, XMLNS/XLINK,
  URL-Schemata in URL-Attributen, Style-Attributen, SVG-/XSL-Tagpraefixen,
  Doctype und den nDPI-4.6-IE-Kommentar-Sonderfaellen.
- Die XSS-Erkennung ist in den bestehenden HTTP-Flow-Risikopfad eingebunden;
  bei positivem XSS-Treffer wird das vorhandene `URL_POSSIBLE_XSS`-Risk-Bit
  gesetzt.
- Es werden keine neuen externen Go-Module und keine neuen OpenWrt-Runtime-
  Abhaengigkeiten eingefuehrt. OpenWrt-Paketversion steigt von `312` auf `313`.

## Verifikation

- `go test ./internal/traffic/libinjection ./internal/traffic -run` mit den
  XSS-, URL-Decoder-, Query-Extraktions- und HTTP-Risikoregressionen: PASS.
- `go build ./...`: PASS.
- `go vet ./...`: PASS.
- `go test ./internal/traffic -run '^$'`: PASS (Testkompilierung).
- Vollstaendige `go test ./...`-Suite: in dieser Runde nicht als bestanden
  ausgewiesen.
- OpenWrt-Paket-/SDK- und Hardwaretests werden separat ausgewiesen; ein
  erfolgreicher Mock oder eine statische Paketpruefung ist kein echter Router-
  Test.

## Bekannte Grenzen

Die Go-XSS-Engine bildet die relevanten Regeln der nDPI-4.6-C-Fassung nach;
SQLi-Fingerprinting ist noch nicht integriert. Dazu fehlen der SQLi-Tokenizer,
die Fingerprint-Blacklist und die Whitelist-Daten. Ebenfalls nicht integriert
ist die optionale PCRE-RCE-Pruefung (`HAVE_PCRE`) einschliesslich der Unix- und
PowerShell-Regelsaetze. nDPI prueft XSS, SQLi und optional RCE in fester
Reihenfolge und stoppt nach dem ersten Treffer. Solange SQLi/RCE fehlen, ist
diese Validator-Reihenfolge nicht vollstaendig reproduziert; die Query-URL-
Validierung ist deshalb weiterhin keine vollstaendige funktionale 1:1-Paritaet.
