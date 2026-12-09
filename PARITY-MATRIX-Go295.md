# Paritätsmatrix Go295 – HTTP URL C-String-Semantik

| Teilfunktion | Status | Referenzverhalten |
|---|---|---|
| NUL-Grenze der gespeicherten URL | Portiert | C-String-Ende begrenzt URL-Sichtbarkeit |
| Host vor URL-Zusammenfügung | Portiert | Bytes nach erstem NUL werden nicht übernommen |
| Request-Target vor URL-Zusammenfügung | Portiert | Bytes nach erstem NUL werden nicht übernommen |
| `..`-Fallback | Portiert | `strstr(url, "..")` kann keine Bytes hinter NUL prüfen |
| Query-Extraktion | Portiert | nutzt denselben C-String-Begrenzer wie der URL-Fallback |
| LibInjection-XSS | Offen | kein eingebundener originalgetreuer Klassifikator |
| LibInjection-SQLi | Offen | kein eingebundener originalgetreuer Klassifikator |
| Optionale PCRE-RCE-Prüfung | Offen | PCRE-Muster und Build-Feature nicht portiert |
| Priorität vor `HTTP_SUSPICIOUS_URL` | Teilweise | C-String-Semantik stimmt; Injection-Klassifikatoren fehlen weiterhin |

Die fokussierten Decoder-, Query- und URL-Traversal-Tests bestehen. Der Race-
Testlauf wurde zeitlich nicht abgeschlossen und wird nicht als bestanden
gewertet. Siehe `CHANGES-Go295.md`.
