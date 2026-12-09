# Go378 – nDPI-4.6-RCE-Regelsemantik präzisiert

Go378 setzt die native HTTP-Query-RCE-Portierung fort. Referenz sind
`src/lib/third_party/include/rce_injection.h` und
`src/lib/ndpi_utils.c` aus nDPI 4.6.

## Portierungsänderungen

- Trennt die Unix- und Windows-Kommando-Prüfpfade. Die Unix-Kommandoregeln
  bleiben case-sensitiv; die Windows-Kommandoalternationen sind durch das
  Inline-`(?i)` der nDPI-PCRE case-insensitiv.
- Die direkte Kommando-Regel am Anfang bzw. nach `=` prüft nur Unix-Kommandos.
  Windows-exklusive Namen wie `systeminfo` oder `cmd.exe` werden dort nicht
  mehr fälschlich als direkter Unix-Treffer behandelt.
- Trennt die Start-/Präfixgrammatiken: Unix akzeptiert u. a. `!`, `$`, `{` und
  die öffnende Parenthese; Windows akzeptiert `(`, `,`, `@` und Quotes nach
  einem gültigen Shell-Separator. Ein Komma ist selbst kein Startseparator.
- Übernimmt die Case-Sensitivität der nDPI-4.6-IF/FOR-PCRE. Die optionale
  Regex wird ohne globale PCRE-Case-Insensitive-Option kompiliert.
- Entfernt eine zusätzliche permissive Behandlung schließender `)`-/`}`-Zeichen
  als Unix-Präfixe.
- Erhält die exakten, case-sensitiven `strstr()`-Sekundärlisten für Unix-
  Pfad-/Environment-Indikatoren und PowerShell-Cmdlets/Optionen.
- XSS → SQLi → RCE und der Abbruch beim ersten erkannten Query-Risiko bleiben
  unverändert.

## Gezielte Abnahme

- `go test ./internal/traffic -run 'TestNDPI46HTTPRCE|TestNativeDPIFatalAlert' -count=1`
  besteht mit dem im Projekt gebündelten Offline-Go-Modulproxy.
- Die neuen Negativfälle decken schließende Klammern/Braces als ungültige
  Präfixe, Windows-only-Direktkommandos, falsche Groß-/Kleinschreibung und
  Komma als Nicht-Separator ab.
- Es wurde **kein Routertest und keine Routerinstallation** ausgeführt.

## Verbleibende Portierungslücke

Die fünf großen Unix-/Windows-/WebLogic-PCRE-Kommando-/Pfad-Alternationen sind
weiterhin durch einen begrenzten nativen Go-Token-/Pfadparser angenähert und
noch keine bytegenaue 1:1-PCRE-Portierung. Go378 korrigiert ihre umgebende
Regelsemantik, behauptet aber keine vollständige nDPI-4.6-Evasionsparität.
Der echte OpenWrt-SDK-/IPK-Build und ein privilegierter Live-Capture sind
separate spätere Build-Abnahmen; Routerabnahme ist bis zur vollständigen
Portierung ausdrücklich nicht Teil dieses Schritts.
