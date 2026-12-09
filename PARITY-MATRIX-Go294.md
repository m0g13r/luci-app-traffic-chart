# Paritätsmatrix Go294 – HTTP URL Query-Decoding

Go294 ergänzt die interne Query-Parsing-Stufe des nDPI-4.6-URL-Validators.
Die Parameteriteration und das byteorientierte URL-Decoding entsprechen den
beobachteten Regeln aus `ndpi_utils.c`: erster `?`, `&`-Tokenisierung,
Abbruch am ersten Token ohne `=`, Trennung am ersten `=`, `+`-zu-Space,
strikte `%HH`-Dekodierung und C-String-NUL-Semantik.

| Teilfunktion | Status | Einschränkung |
|---|---|---|
| Query-Beginn / Parameter-Tokenisierung | Portiert | erster `?`; `&`; leere Tokens werden übersprungen |
| Key-/Value-Trennung | Portiert | erstes `=` trennt; Token ohne `=` beendet die Iteration |
| URL-Decoding | Portiert | byteweise `%HH`, `+` wird Space, ungültige Sequenz verwirft den Wert |
| C-String-Semantik | Portiert | NUL beendet URL bzw. decodierten Wert |
| XSS-Klassifikation | Offen | originaler LibInjection-XSS-Port fehlt |
| SQLi-Klassifikation | Offen | originaler LibInjection-SQLi-Port fehlt |
| RCE-Klassifikation | Offen | optionaler PCRE-Zweig und Regex-Konfiguration fehlen |
| `..`-Fallback-Priorität | Teilweise | korrekt nur dann, wenn noch kein nicht portierter Query-Klassifikator greifen würde |

Die neuen Parser-Helfer ändern in Go294 allein noch keine ausgegebenen Risiko-Bits.
Sie bilden die korrekte Eingabeaufbereitung für das nächste Inkrement.
