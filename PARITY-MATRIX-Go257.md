# PARITY-MATRIX-Go257

| Shell-Verhalten | Go257-Portierung | Nachweis |
|---|---|---|
| `for x in $(uci -q get ...)` fuehrt nach Default-IFS-Word-Splitting eine Pathname-Expansion aus | Glob-Muster werden mit BusyBox `ash` im geerbten Arbeitsverzeichnis expandiert; Nicht-Glob-Werte verwenden weiter den direkten Go-Split | `TestNSSQoSDNSRedirectExcludePathnameExpansionMatchesBusyBoxAsh` |
| `*`/`?`/`[...]` folgen BusyBox-POSIX-Globregeln | Sortierung, fehlende Treffer, Dotfile-Regel und `[!...]`/`[^...]` entsprechen der Shellreferenz | gleicher BusyBox-Differentialtest |
| Die Zeichenklasse `[A-Za-z0-9._-]` wird erst auf expandierte Tokens angewendet | Go validiert die tatsaechlich expandierten Namen und erzeugt dieselben Warnungen / DNS-Exclusion-Werte | gleicher BusyBox-Differentialtest |

Die Aenderung schliesst die im Go256-Konfigurationspfad noch fehlende
Pathname-Expansion. Sie belegt keine vollstaendige Gesamtsystemparitaet; SDK-,
Hardware-, Lizenz- und weitere Differential-Gates bleiben offen. Siehe
`CHANGES-Go257.md`.
