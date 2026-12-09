# Go295 – nDPI-4.6-C-String-Grenzen bei HTTP-URLs

Go295 schließt eine Byte-Semantik-Abweichung in der HTTP-URL-Prüfung.
`ndpi_validate_url()` verwendet `strchr()`, `strstr()`, `strlen()` und C-
Strings. Ein eingebettetes NUL-Byte beendet daher den sichtbaren URL-Wert;
Bytes dahinter dürfen weder in die URL-Zusammensetzung noch in die literale
`..`-Suche einfließen.

Die neue gemeinsame Hilfsfunktion `ndpi46CString()` bildet diese Grenze
byteorientiert nach. Sie wird jetzt bei der Zusammensetzung aus Host und
Request-Target sowie beim `HTTP_SUSPICIOUS_URL`-Fallback angewendet. Der bereits
portierte Query-Parser verwendet dieselbe Hilfsfunktion, sodass Query-Extraktion
und URL-Fallback dieselbe C-String-Sicht haben.

## Regressionen

- `..` hinter einem NUL-Byte erzeugt kein Traversal-Risiko.
- `..` vor einem NUL-Byte bleibt ein Treffer.
- NUL im Host beendet den Host-Anteil vor dem Zusammenfügen.
- NUL im Request-Target beendet den Target-Anteil vor dem Zusammenfügen.
- Die bestehenden URL-Query- und Decoder-Regressionen bleiben unverändert.

## Referenz

- nDPI 4.6 `src/lib/ndpi_utils.c`, `ndpi_validate_url()`:
  https://github.com/ntop/nDPI/blob/4.6/src/lib/ndpi_utils.c
- C-String-Funktionen `strstr()` / `strchr()` / `strlen()` bestimmen die
  sichtbare Eingabegrenze der Referenz.

## Verifikation

- Fokussierte URL-Query-, Decoder- und Traversal-Regressionen: **PASS**.
- Race-Testlauf derselben Tests wurde nach 300 Sekunden nicht abgeschlossen;
  daher **nicht als PASS gewertet**.
- Build-/Vet-/Modulprüfung werden separat ausgewiesen.

## Noch offen

Die URL-Query-Werte werden weiterhin nicht durch LibInjection-XSS oder
LibInjection-SQLi klassifiziert. Die optionale PCRE-RCE-Prüfung und deren
Priorität vor dem `..`-Fallback fehlen ebenfalls. Go295 stellt daher noch
keine vollständige URL-Validator-Parität her.
