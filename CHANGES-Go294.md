# Go294 – nDPI-4.6-HTTP-URL-Query-Decoding

Go294 portiert die Query-Extraktions- und URL-Decoding-Stufe aus
`ndpi_validate_url()` in `src/lib/ndpi_utils.c` des nDPI-4.6-Tags.

Die neue interne Hilfsfunktion `ndpi46HTTPURLQueryValues()` bildet die C-
Semantik nach: erster `?` als Query-Beginn, Trennung über `&` wie bei
`strtok_r`, Abbruch beim ersten Parameter ohne `=`, Aufteilung am ersten `=`;
leere und fehlerhaft kodierte Werte werden nicht zur Klassifikation übergeben.
`ndpi46URLDecode()` dekodiert `%HH` byteweise, wandelt `+` in ein Leerzeichen
um und verwirft den gesamten Wert bei ungültigen Prozentsequenzen. Eingebettete
NUL-Bytes begrenzen die sichtbare C-Zeichenkette sowohl im Eingangs-URL-Wert als
auch im dekodierten Wert.

**Wichtig:** Dieser Schritt fügt noch keine XSS-/SQLi-/RCE-Risikoerkennung hinzu.
Die dekodierten Werte werden für den nachfolgenden Port der originalen
LibInjection- und optionalen PCRE-Prüfer bereitgestellt. Bis diese
Klassifikatoren integriert sind, bleibt die Go293-Paritätslücke bestehen:
Ein Query-Wert, den nDPI als Risiko klassifiziert, kann in Go weiterhin
unentdeckt bleiben und der `..`-Fallback kann dadurch zusätzlich greifen.

## Referenz

- nDPI 4.6 `src/lib/ndpi_utils.c`, `ishex()` / `ndpi_url_decode()` und
  `ndpi_validate_url()` (insbesondere Parameteriteration und Priorität der
  XSS-/SQLi-/optionalen RCE-Klassifikatoren vor `HTTP_SUSPICIOUS_URL`):
  https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_utils.c

## Verifikation

- URL-Decoding: `+`, `%HH`, Hex-Groß-/Kleinschreibung, weitere `=`, nicht-UTF-8
  Bytes, NUL-Abbruch und ungültige Prozentsequenzen: **PASS**.
- Query-Extraktion: Parameterreihenfolge, leere Tokens/Werte, fehlerhafte
  Kodierung, fehlendes `=`, erstes `=` und NUL-Abbruch: **PASS**.
- Vorhandene URL-Traversal-Regressionstests: **PASS**.
- Vollständige Paket-Test-Suite wurde in diesem Inkrement nicht abgeschlossen
  und wird nicht als bestanden gewertet.

## Noch offen

LibInjection-XSS, LibInjection-SQLi, die optionale PCRE-RCE-Prüfung sowie die
Verdrahtung dieser Klassifikatoren mit der nDPI-Risiko-Priorität. Die komplette
HTTP-URL-Parität ist damit weiterhin nicht erreicht.
