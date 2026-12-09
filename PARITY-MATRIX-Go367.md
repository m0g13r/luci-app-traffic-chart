# Go367 – Sicherheits- und Build-Parität

| Bereich | Go367-Stand | Grenze / Abnahme |
|---|---|---|
| OpenWrt-Mindestziel | 24.10 bleibt verbindlich; Go-1.22-Modulziel und Go-1.23-Hostcompiler bleiben unverändert | Kein echter 24.10-SDK-/IPK-Build in dieser Umgebung |
| LibInjection-Quelle | Upstream v0.2.2 wird per `go.sum` gepinnt und im Build-Ordner isoliert gepatcht | `go.mod` trägt weiterhin v0.2.2; reine SCA-Versionsscanner melden den alten Versionsbereich weiter |
| MySQL unvollständige Exponenten | Upstream-PR #74 in `sqli_parse.go` zurückportiert | Tatsächlicher Upstream-Quellpatch wird beim echten Paketbau angewandt; Netzwerkdownload hier nicht möglich |
| SQLi Stringliteral-CPU | Upstream-PR #133 / GHSA-974q-67pr-5pc2: beide quadratischen Präfix-Rescans beseitigt | Kein vollständiger Differential-Fuzz-Lauf gegen v0.3.4+ |
| XSS URL-Scheme | TAB/CR/LF/NUL werden in der URL-Scheme-Normalisierung ignoriert | Gezielte lokale XSS-/HTML5-Regressionssuite bestanden |
| Isolierter Build-Schritt | Kopie aus Modulcache, `go mod verify`, Quellkontext-Prüfung, Patches und lokale `replace`-Direktive | Cache-/Hashprüfung gegen echtes Modul hier nicht ausgeführt |
| Paket-Mock | `lib/go-cross` und versionierter Hostcompiler-Pfad werden erfolgreich vorbereitet und kompiliert | Der Mock nutzt eine temporäre Test-Fixture; er erzeugt kein IPK und ersetzt keinen echten Modul-Build |

Details: `CHANGES-Go367.md`, `go/patches/libinjection-go-v0.2.2-security.patch`.
