# Go377 – WebLogic-RCE-Kommandogrammatik im nativen Go-DPI erweitert

Go377 setzt die nDPI-4.6-RCE-Portierung im nativen HTTP-Query-Prüfpfad fort.
Referenz ist `src/lib/third_party/include/rce_injection.h` aus nDPI 4.6.

## Umsetzung

- Ergänzt die Windows-Kommandovarianten aus der separaten WebLogic-RCE-Regel,
  darunter `systemproperties*`, `psshutdown`, `psservice`, `pssuspend`,
  `psloggedon`, `pslist`, `pspasswd`, `psping`, `psgetsid`, `psexec`, `psfile`,
  `psinfo` und `pskill`.
- Erweitert den Kommando-Tokenparser für verschachtelte Quote-/Caret-Escapes
  sowie für Windows-Executable-Pfade mit Leerzeichen, Laufwerkspräfixen und
  UNC-Pfaden. Der Parser löst den Programmnamen vor nachfolgenden Argumenten
  wie `/c` auf.
- Behält die direkte Befehlsprüfung am Anfang eines Query-Werts und nach `=`;
  Unix-Kommandos bleiben case-sensitiv, Windows-Kommandos case-insensitiv.
- Die zwei syntaktisch direkt portierten Regeln (Unix-Shell-Ausdrücke und
  Windows-IF/FOR) bleiben Go-RE2. Die großen Unix-/Windows-/WebLogic-
  Kommandoalternationen werden weiterhin mit einem begrenzten Go-Token-/Pfad-
  parser nachgebildet; es wird kein PCRE-Laufzeitmodul hinzugefügt.
- Die exakten sekundären nDPI-4.6-Unix-Pfad-/Environment- und PowerShell-
  Stringlisten bleiben case-sensitive Teilstring-Prüfungen.
- Reihenfolge und Abbruchsemantik bleiben XSS → SQLi → RCE; ein RCE-Treffer
  beendet die Query-Prüfung vor dem verdächtigen-URL-`..`-Fallback.

## Abnahme

- Gezielte RCE-/HTTP-Query-Regressionsprüfungen bestehen mit der echten
  `libinjection-go`-Quelle v0.2.2 und leerem Netzwerkzugriff über den im Projekt
  gebündelten Offline-Go-Proxy.
- Vollständige nDPI-PCRE-Evasionsparität ist weiterhin nicht erreicht.
  Insbesondere werden die großen alternierenden Kommando-Regexe nicht als
  1:1-Portierung ausgegeben.
- Ein vollständiger OpenWrt-SDK-/IPK-Build, privilegierter Live-Capture und
  Router-/NSS-/Kernel-Hardwaretest sind nicht bestätigt.
