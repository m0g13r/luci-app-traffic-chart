# Paritaetsmatrix Go319 – HTTP-Query-XSS

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| Query-Extraktion | Portiert | Erster `?`, `&`-Tokenisierung, Abbruch beim ersten Token ohne `=`, erster `=` trennt Key und Wert. |
| Prozent-Decodierung | Portiert | Byteweise `%HH`, `+` als Space, ungueltige Escape-Sequenz verwirft nur den Parameterwert, NUL beendet den C-String. |
| HTML5-XSS | Portiert | Fuenf Parse-Kontexte (DataState plus vier Attributwert-Kontexte), fokussierte Referenzvektoren. |
| Blacklist-Regeln | An nDPI 4.6 angepasst | BLACKTAG/BLACKATTR, generisches `on*`, XMLNS/XLINK, SVG-/XSL-Praefixe und URL-Attribute entsprechen dem eingebetteten C-Verhalten. |
| HTML-Entity-Decodierung | Portiert | Numerische dezimale/hexadezimale Entitaeten in URL-Praefixen, NUL-/LF-Semantik und Prefix-Vergleich. |
| IE-Kommentar-Sonderfaelle | Portiert | Backtick, `[if`, XML, IMPORT und ENTITY gemass nDPI-4.6-C-Pruefung. |
| HTTP-Flow-Risk | Verifiziert | Positiver XSS-Parameter setzt das vorhandene `URL_POSSIBLE_XSS`-Bit. |
| SQLi-Fingerprinting | Offen | Vollstaendiger Tokenizer, Fingerprinttabellen und False-Positive-Whitelist fehlen. |
| PCRE-RCE | Offen | Nur bei `HAVE_PCRE`; Regex-Satz und Unix-/PowerShell-Keywordlisten fehlen. |
| Validator-Reihenfolge | Teilweise | XSS-Stufe vorhanden; Stop-on-first-risk fuer SQLi/RCE noch nicht reproduzierbar. |
| Traversal-Fallback | Vorhanden, aber Folgeeffekt offen | `..`-Fallback existiert; die davorliegenden SQLi-/RCE-Stufen koennen noch keine Treffer unterdruecken. |
| Build/Vet/Testkompilierung | PASS | `go build ./...`, `go vet ./...`, `go test ./internal/traffic -run '^$'`. |
| Fokussierte Regressionen | PASS | XSS-Engine, URL-Decodierung, Query-Extraktion und HTTP-Risikopfad. |
| Vollstaendige Testsuite | Nicht bestaetigt | In dieser Runde nicht vollstaendig als bestanden ausgewiesen. |
| OpenWrt | Paketversion 313 | Keine neuen externen Go-/Runtime-Abhaengigkeiten; echte SDK-/IPK-/Hardwaretests separat nachweisen. |
| Gesamtparitaet | Nicht erreicht | SQLi, optionale PCRE-RCE und vollstaendige URL-Validator-Stoppreihenfolge bleiben offen. |
