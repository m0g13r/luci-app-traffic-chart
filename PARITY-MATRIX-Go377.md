# Go377-Portierungsmatrix

| nDPI-4.6-Bereich | Go377-Stand | Grenze |
|---|---|---|
| Unix-Shell-Ausdrücke | Als Go-RE2-Regel portiert | Go-RE2 folgt RE2-Semantik; der Ausdruck ist im verwendeten Muster kompatibel |
| Windows IF/FOR | Als Go-RE2-Regel portiert | Nimmt die in nDPI beschriebene IF/FOR-Grammatik ab |
| Unix-/Windows-/WebLogic-RCE-Kommandos | Native Go-Tokenisierung mit Separatoren, direkten `^`-/`=`-Starts, bekannten Kommandos, Quotes, Carets und Pfaden | Keine vollständige 1:1-PCRE-Übersetzung der großen Kommandoalternationen |
| Windows-Pfade | Laufwerks- und UNC-Pfade, auch unquoted mit Leerzeichen; Executable-Suffix wird vor Argumenten ausgewertet | Abdeckung bleibt auf typische Windows-Ausführungsendungen und die nDPI-Kommandoliste begrenzt |
| Unix-Sekundärmarker | nDPI-4.6-Stringlisten für Shell-Umgebungswerte, Pfade und Executables | Bewusst case-sensitive Teilstringprüfung wie in der Referenz |
| PowerShell-Sekundärmarker | nDPI-4.6-Cmdlet-/Optionsliste | Bewusst case-sensitive Teilstringprüfung wie in der Referenz |
| HTTP-Query-Priorität | XSS → SQLi → RCE; erster Treffer beendet Prüfung vor `..`-Fallback | Gilt für den implementierten HTTP-Query-Pfad, nicht als Behauptung vollständiger HTTP-Body-Inspektion |
| Laufzeit | Reine Go-Erkennung, kein PCRE-/Netifyd-Laufzeitdienst | Vollständige nDPI-/Netify-Agent-Parität bleibt offen |

Gezielte Tests: `go/internal/traffic/native_dpi_rce_test.go`.
Weitere Portierungsschritte: `CHANGES-Go377.md` und `PARITY-MATRIX.md`.
