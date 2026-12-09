# Go368 – Sicherheitskorrekturen und OpenWrt-Build-Parität

| Bereich | Go368-Stand | Grenze / Abnahme |
|---|---|---|
| OpenWrt-Mindestziel | 24.10 bleibt verbindlich; Go-1.22-Modulziel und Go-1.23-Hostcompiler | echter SDK-/IPK-Build hier nicht verfügbar |
| SQLi-Modul | `libinjection-go v0.2.2` bleibt per `go.sum` gepinnt | SCA-Scanner sehen weiterhin die alte Modulkennung |
| SQLi Scientific Notation | PR #74 wird nur in der isolierten Build-Kopie auf `sqli_parse.go` angewandt; zusätzlich HTTP-Query-Regression/defense in depth | Originalmodul im Cache bleibt unverändert |
| SQLi Stringliteral-CPU | PR #133 / GHSA-974q-67pr-5pc2 patcht redundante Präfixsuche und O(1)-Cursorberechnung | echter Moduldownload und Differential-Fuzzing nicht ausgeführt |
| XSS URL Scheme | rohes TAB/LF/CR, numerische Referenzen sowie `&Tab;` und `&NewLine;` werden wie im Upstream-URL-Check normalisiert | lokale XSS-/HTML5-Regressionen bestehen; volle C/Go-Parität nicht nachgewiesen |
| Named-Entity-Regeln | nur exakte Schreibweisen `&Tab;` und `&NewLine;` mit Semikolon dekodiert | weitere HTML-Named-Entities werden nicht allgemein dekodiert |
| Modul-Integrität | Go SumDB bleibt bei `go mod download` aktiv; `go mod verify` ist vor dem Patch vorgesehen | nicht gegen echten Modulcache ausgeführt, da Moduldownload nicht verfügbar |
| Isolierter Build | Modulquelle kopieren, Patchkontext prüfen, Patches anwenden, lokale `replace`-Direktive nur in Build-Kopie | Paket-Build-Mock besteht mit Test-Fixture, kein echtes IPK; echter Modulfund fehlt |
| Compile-Toolchain | OpenWrt 24.10 `lib/go-cross` sowie versionierte Go-Pfade neuerer Feeds | beide Build-Mock-Pfade bestehen; echter SDK-Build nicht durchgeführt |

Die funktionale nDPI-/Netify-Parität bleibt nach `PARITY-MATRIX.md` begrenzt;
Go368 ändert gegenüber Go367 nur die genannten Sicherheits- und Buildpfade.
