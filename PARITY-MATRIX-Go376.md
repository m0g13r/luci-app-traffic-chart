# Go376 – Portierungs- und Paritätsmatrix

| Bereich | Go376-Verhalten | Grenze / Abnahme |
|---|---|---|
| LibInjection | Produktiver Build nutzt `github.com/corazawaf/libinjection-go` v0.2.2 aus dem bereitgestellten Modularchiv; Offline-Go-Proxy-Fallback ist gebündelt | `go.sum` prüft das Archiv; die Quelle wird in den Modulcache und dann in eine isolierte Security-Patch-Kopie übernommen |
| HTTP XSS | Bestehender C-kompatibler HTML5-/LibInjection-XSS-Pfad | Keine vollständige nDPI-4.6-Testkorpus-Parität beansprucht |
| HTTP SQLi | Echte pure-Go LibInjection-SQLi-Fingerprintfunktion; gezielte MySQL-Exponent-Härtung bleibt aktiv | Kein vollständiger Beweis aller historischen nDPI-LibInjection-Fingerprints |
| HTTP RCE | Zwei nDPI-4.6-Regeln (Unix-Shell-Ausdrücke und Windows-IF/FOR) als Go-RE2; Shell-Separatoren, direkte Befehlswerte und ausgewählte Evasionsformen; vollständige Unix-/PowerShell-Sekundärlisten | Fünf komplexe Kommando-/Pfad-PCRE-Regeln sind durch einen begrenzten Token-/Pfadparser angenähert, nicht 1:1 portiert |
| URL-Risikopriorität | XSS → SQLi → RCE; erster Treffer beendet Query-Validierung und liegt vor dem `..`-Fallback | Weitere HTTP-Request-Body-/Credential-Metadaten bleiben offen |
| Laufzeit | Ein nativer Go-Capture-Prozess, kein Netifyd-Laufzeitpfad; RCE ist Bestandteil der HTTP-DPI | Kein separater RCE-/PCRE-Dienst; kein `libndpi`-Link |
| Build | Echte Modulquelle kompiliert; `trafficchartd` bleibt CGO-frei | Kein echter OpenWrt-SDK-/IPK-Build in dieser Abnahme |

Die vorherigen Go375-Paritätskorrekturen bleiben enthalten. Details des neuen
Schritts stehen in `CHANGES-Go376.md`; die Runtime-Entkopplung von Netifyd ist
in `CHANGES-Go374.md` dokumentiert.
