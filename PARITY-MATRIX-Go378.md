# Paritätsmatrix Go378 – HTTP-RCE-Regelsemantik

| nDPI-4.6-Bereich | Go378-Stand | Noch offen |
|---|---|---|
| Unix command injection (Regex 1/2) | Native Go-Token-/Pfadprüfung mit Unix-Trennzeichen, Shell-Präfixen und case-sensitiven Kommandos | Große Kommando-/Pfad-Alternation und alle Evasionsvarianten noch nicht 1:1 übertragen |
| Windows command injection (Regex 3) | Separater Token-/Pfadpfad; case-insensitive Kommandos; Caret-/Quote- und Laufwerks-/UNC-Pfadbehandlung | Große Windows-Kommandoliste und PCRE-Evasionsgrammatik noch angenähert |
| WebLogic RCE (Regex 4) | `systemproperties*` und PsTools-/Admin-Kommandofamilien über Windows-Regelpfad ergänzt | Vollständige verschachtelte PCRE-Kommandogrammatik noch nicht 1:1 portiert |
| Unix shell expressions (Regex 5) | Direkte Go-RE2-Portierung | Keine bekannte Syntaxlücke innerhalb der übertragenen Ausdrucksregel; RE2-/PCRE-Randverhalten bleibt differenziell abzugleichen |
| Windows IF/FOR (Regex 6) | Direkte Go-RE2-Portierung; case-sensitiv; `in\(`-Literal wie im Upstream-RegEx | Upstream-Beispielkommentar enthält FOR-Whitespace, das die konkrete PCRE nicht akzeptiert; bewusst am Code statt Kommentar ausgerichtet |
| Direct Unix RCE (Regex 7) | Eigener Unix-only-Startpfad am Anfang und nach `=` | Kommandomenge und alle Assignment-/Quote-/Pfad-Evasionsfälle bleiben Teil der großen Regelannäherung |
| `ush_commands[]` | Case-sensitive Teilstring-Prüfung der nDPI-4.6-Liste | Keine bekannte Listenlücke; Laufzeitverhalten durch `strings.Contains` umgesetzt |
| `pwsh_commands[]` | Case-sensitive Teilstring-Prüfung der nDPI-4.6-Liste | Keine bekannte Listenlücke; Laufzeitverhalten durch `strings.Contains` umgesetzt |
| HTTP-Query-Priorität | XSS → SQLi → RCE, erster Treffer beendet die Prüfung | Vollständige PCRE-Evasionsparität wirkt sich weiterhin auf RCE-Treffer aus |

## Lokale Änderungskontrolle

Der fokussierte RCE-/HTTP-Regressionstest und die Fatal-TLS-Alert-Regression
bestehen. Kein Routertest und keine Routerinstallation wurden ausgeführt.
