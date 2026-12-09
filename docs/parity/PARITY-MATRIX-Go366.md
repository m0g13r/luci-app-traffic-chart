# Go366 – HTTP-Query-SQLi: MySQL-Scientific-Notation-Mitigation

| Funktion | Go366-Stand | Grenze |
|---|---|---|
| HTTP-Query-SQLi | Unveränderter LibInjection-Check plus zweiter Check mit Backport des Upstream-PR-#74-Verhaltens für unvollständige MySQL-Exponenten | Nur der bekannte Scientific-Notation-Bypass wird gezielt adressiert; keine vollständige Aktualisierung des externen Moduls |
| Token-Normalisierung | `1.e`, `10.10E`, `1e+` etc. werden an SQL-Token-Grenzen wie im Upstream-Parser verworfen; Hex-/Binärliterale und gültige Exponenten bleiben erhalten | Stringbasierter Adapter am HTTP-Query-Einstieg statt vollständigem Parser-Backport; ungewöhnliche Eingaben müssen mit der echten LibInjection-Version gegengeprüft werden |
| Abhängigkeit | `github.com/corazawaf/libinjection-go` bleibt v0.2.2, um das Go-1.23-/OpenWrt-24.10-Buildziel nicht mit einer Go-1.24.6-Anforderung zu brechen | Modulversion selbst liegt weiter im AIKIDO-2026-10324-betroffenen Versionsbereich |
| Verifikation | Isolierte Backport-Unit-Tests bestanden; end-to-end-Vektoren ergänzt; OpenWrt-Rezeptprüfung und SDK-Mock | Echter Modulabruf, komplette Go-Testsuite und echter SDK-/IPK-Build nicht bestätigt |

Details: `CHANGES-Go366.md`.
