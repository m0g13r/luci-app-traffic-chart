# Go366 – HTTP-SQLi-Mitigation für MySQL-Scientific-Notation

## Implementiert

- Der HTTP-Query-SQLi-Einstieg führt weiterhin zuerst den regulären
  `libinjection-go`-Check auf dem unveränderten dekodierten Parameterwert aus.
- Wenn dieser nicht anschlägt, wird ein zweiter Check mit einem gezielt
  normalisierten Wert ausgeführt. Die Normalisierung backportiert das
  Verhalten aus Coraza `libinjection-go` PR #74: unvollständige numerische
  Exponenten wie `1.e`, `10.10E` und `1e+` werden wie im Upstream-Fix als
  SQL-Token verworfen.
- Die Normalisierung berücksichtigt Hex-/Binärliterale und den relevanten
  Oracle-D/F-Suffixpfad, verändert vollständige Exponenten nicht und startet
  nur bei einem SQL-Tokenanfang. Der zweite Durchlauf wird nur ausgeführt, wenn die Token-Normalisierung
  den Parameter tatsächlich verändert hat.
- Regressionen decken die vier im Upstream-PR dokumentierten MySQL-Bypassformen
  ab: Klammer, Modulo, Division und bitweise Operation. Zusätzliche Tests
  prüfen unvollständige Exponenten mit Vorzeichen, vollständige Exponenten,
  Hex-/Binärzahlen, gültige Exponenten und Token-Grenzen innerhalb von Barewords.

## Sicherheitsgrenze

Die Go-Abhängigkeit bleibt vorerst auf `github.com/corazawaf/libinjection-go`
**v0.2.2** gepinnt. Diese Modulversion liegt weiterhin im von
AIKIDO-2026-10324 gemeldeten betroffenen Bereich 0.1.0–0.2.3. Go366 backportiert
nur die konkrete Scientific-Notation-Parserkorrektur aus Upstream-PR #74 an
unserem einzigen HTTP-Query-SQLi-Aufruf. Das ändert die Modulversion nicht,
behebt nicht automatisch andere mögliche Fehler des Moduls und ist keine
Freigabe der unveränderten Abhängigkeit als vollständig sicher.

Upstream-Fix-Releases ab v0.3.0 deklarieren Go 1.24.6. Das bisher unterstützte
OpenWrt-24.10-Buildziel verwendet eine Go-1.23-Toolchain; ein stilles Upgrade
würde dieses Buildziel brechen. Eine vollständige Abhängigkeitsaktualisierung
muss deshalb mit einer passenden OpenWrt-/Go-Toolchain-Änderung gemeinsam
geplant und auf dem echten SDK gebaut werden.

## Verifikation

- Die isolierten Go-Tests für den Backport-Tokenizer bestehen mit der lokalen
  Go-1.23.2-Toolchain.
- Die vier end-to-end HTTP-Query-Regressionen wurden in die vorhandene
  `native_dpi_url_test.go`-Suite aufgenommen, konnten hier aber nicht gegen
  das echte externe Modul ausgeführt werden: v0.2.2 ist nicht im lokalen
  Modulcache und der Go-Modulproxy ist nicht erreichbar.
- Die eigenständigen lokalen XSS-/HTML5-Tests sind unabhängig vom externen
  SQLi-Modul ausführbar.
- OpenWrt-Rezept- und Dependency-Graph-Prüfung sowie der SDK-Orchestrierungs-
  Mock werden separat ausgeführt. Ein Mock ist kein echter SDK-/IPK-Build.

Details und offene Grenzen: `PARITY-MATRIX-Go366.md` und `PARITY-MATRIX.md`.

## Upstream-Quellen

- Aikido-Advisory AIKIDO-2026-10324: https://intel.aikido.dev/cve/AIKIDO-2026-10324
- Fix-PR #74: https://github.com/corazawaf/libinjection-go/pull/74
- Release mit Fix ab v0.3.0: https://github.com/corazawaf/libinjection-go/releases/tag/v0.3.0
- Aktueller Upstream-Stand v0.3.7: https://github.com/corazawaf/libinjection-go/releases/tag/v0.3.7
