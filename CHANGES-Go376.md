# Go376 – echte LibInjection-Quelle und native HTTP-RCE-Prüfung

Go376 setzt die HTTP-Query-Portierung mit der vom Anwender bereitgestellten
LibInjection-Go-v0.2.2-Quell-ZIP fort. Die Quelle wurde lokal in den Go-
Modulcache übernommen und das Originalarchiv als lokaler Go-Proxy-Fallback unter
`go/third_party/goproxy/` in den Quellbaum aufgenommen. Bei leerem Modulcache
kann der Build das Archiv offline laden; Go verifiziert es gegen den bereits
gepinnten `go.sum`-Hash. Der produktive Daemon wird gegen das echte Modul gebaut.
Der zuvor bei isolierten Compile-Prüfungen verwendete temporäre Stub ist nicht
Bestandteil des Quellstands und wird für diesen Build nicht verwendet.

## Native HTTP-Query-RCE

`ndpi46HTTPURLQueryRiskBits` prüft jetzt jeden gültig dekodierten Query-Wert in
der Reihenfolge XSS → SQLi → RCE. Ein gefundener Risikotyp beendet die
Query-Schleife; deshalb wird eine erkannte RCE vor dem nachfolgenden literalen
`..`-Fallback veröffentlicht. Die schon vorhandene URL-Decodierung,
NUL-/C-String-Behandlung und SQLi-Normalisierung bleiben unverändert.

Der neue Go-Pfad `native_dpi_rce.go` ist CGO-frei und enthält:

- Unix-Shell-Trennzeichen, Pipe-/AND-/OR-Verkettung, Command-Substitution,
  Backticks, Prozesssubstitution und Shell-Funktionsmuster;
- direkte Kommandos am Anfang eines Query-Werts und nach `=`;
- häufige Unix-/Windows-Kommandos, absolute Pfade und ausgewählte
  Quoting-, Backslash- und CMD-Caret-Evasionsformen;
- direkte Go-RE2-Portierung der Unix-Shell-Expression- und Windows-`IF`-/`FOR`-Regeln;
- die vollständige sekundäre Unix-Environment-/Dateisystem-Marker-Liste aus nDPI 4.6;
- die vollständige sekundäre PowerShell-Cmdlet-/Optionsliste aus nDPI 4.6;
- case-sensitive Teilstring-Semantik für diese sekundären Marker; die übrigen komplexen Kommando-/Pfadregeln werden mit einem begrenzten Parser angenähert.

Die Erkennung nutzt begrenzte Tokenisierung und feste Kommando-/Indikatorlisten;
sie startet keine Shell, führt keine Nutzdaten aus und benötigt kein PCRE.

## Abgrenzung

nDPI 4.6 bietet die optionale `HAVE_PCRE`-Prüfung mit sieben PCRE-Regeln und
zusätzlichen Unix-/PowerShell-Strings. Die sekundären Stringlisten sind auf den
nDPI-4.6-Stand abgeglichen. Die einfachen Unix-Shell-Expression- und Windows-
IF/FOR-Regeln sind direkt in Go-RE2 übersetzt; die übrigen fünf PCRE-Regeln mit
großen evasionsspezifischen Kommandoalternationen werden durch den begrenzten
Token-/Pfad-Erkenner angenähert, nicht 1:1 als Regex portiert. Quelle:
`https://github.com/ntop/nDPI/blob/4.6/src/lib/third_party/include/rce_injection.h`.
Die Go-Implementierung ist deshalb weiterhin keine vollständige PCRE-Portierung.
Nicht alle komplexen Pfad-, Regex- und Parser-Evasionsfälle sind abgedeckt.
HTTP-Passwort-Formfelder, Credential-Metadatenexport, HTTP/2-Frameanalyse sowie
weitere nDPI-/Netify-Agent-Paritätslücken bleiben offen.

## Versions-/Paketstand

`VERSION`, OpenWrt-Paketversion, Paket-Prüfscript und aktuelle Dokumentation
stehen auf Go376 / Paketversion 376. OpenWrt 24.10 und Go 1.22 in `go.mod`
bleiben unverändert. Die LibInjection-Abhängigkeit bleibt auf v0.2.2 gepinnt;
der bestehende isolierte Paket-Build-Backport für PR #74 und PR #133 bleibt
bestehen.

## Verifikation in dieser Arbeitsumgebung

Die echte bereitgestellte Modulquelle wurde aus dem Archiv in den lokalen
Go-Modulcache übernommen und gegen die bereits vorhandenen `go.sum`-Hashes
verifiziert. Zusätzlich wurde der Offline-Proxy-Fallback aus dem gebündelten
Archiv mit vollständig leerem Modulcache erprobt. `trafficchartd` baut ohne
Compile-Stub. Die fokussierten Tests für
Unix-/Windows-/PowerShell-RCE, dekodierte HTTP-Query-Risiken, XSS-/SQLi-Priorität
und den `..`-Fallback bestehen. Ein echter OpenWrt-SDK-/IPK-Build,
privilegierter Live-Capture und Router-/NSS-/Kernel-Hardwaretest sind nicht
Bestandteil dieser Abnahme.
