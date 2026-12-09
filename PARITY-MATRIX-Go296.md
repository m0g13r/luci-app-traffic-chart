# Paritätsmatrix Go296 – WordPress-Risiko bei HTTP-Fehlerantworten

| Teilfunktion | Status | Referenzverhalten |
|---|---|---|
| Flow-Speicherung der ersten HTTP-Methode | Portiert | entspricht `flow->http.method`; nur erster gespeicherter Request |
| Flow-Speicherung der ersten HTTP-URL | Portiert | Host + Target, absolute `http://`-URL bleibt unverändert |
| Methoden-Normalisierung | Portiert | `ndpi_http_str2method()`: erstes Byte bzw. zweites Byte bei `P` |
| HTTP-Statusbereich | Portiert | nur 400 bis 509 löst den Error-Code-Pfad aus |
| `POST` + `/wp-admin/` | Portiert | setzt zusätzlich `POSSIBLE_EXPLOIT` |
| `GET` + `/wp-content/uploads/` | Portiert | setzt zusätzlich `POSSIBLE_EXPLOIT` |
| Pfadvergleich | Portiert | erster `/`, case-sensitiv, Präfix inklusive abschließendem `/` |
| Bidirektionale Flow-Risiken | Portiert | HTTP-Risikobits werden in beide Tuple-Richtungen publiziert |
| LibInjection-XSS / SQLi | Offen | Go-Klassifikator fehlt weiterhin |
| Optionale PCRE-RCE-Prüfung | Offen | PCRE-Muster und Feature-Gate nicht portiert |
| URL-Risiko-Priorität vor `..` | Teilweise | Query-Extraktion und C-String-Semantik portiert, Klassifikatoren fehlen |

Die fokussierten HTTP-Tests einschließlich Race Detector sowie Build, Vet und
Modulprüfung bestehen. Die vollständige Paket-Testsuite wurde nicht als
bestanden gewertet. Siehe `CHANGES-Go296.md`.
