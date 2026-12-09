# Go367 – OpenWrt-24.10-kompatible LibInjection-Sicherheits-Backports

## Sicherheitskorrekturen

- Die direkte Modulversion bleibt absichtlich `github.com/corazawaf/libinjection-go`
  **v0.2.2**, damit das verbindliche Mindestziel OpenWrt 24.10 und dessen
  Go-1.23-Toolchain nicht angehoben werden muss.
- `Build/Prepare` kopiert die checksum-geprüfte Modulquelle aus dem persistenten
  `DL_DIR/go-mod-cache` in den isolierten Paket-Build-Ordner. Dort werden vor
  dem Compile-Schritt drei gezielte Quellpatches angewandt:
  - Upstream-PR #74: MySQL-Zahlen mit unvollständigem Exponenten (`1.e`, `10.10E`,
    `1e+`) werden nicht mehr als Barewords emittiert.
  - Upstream-PR #133 / GHSA-974q-67pr-5pc2: die redundante Präfixsuche in
    `isBackslashEscaped` entfällt und `parseStringCore` berechnet die Position
    des Delimiters in O(1), statt den wachsenden Präfix wiederholt zu scannen.
- Das Patchskript prüft vor dem Anwenden die erwarteten Quellstellen, führt
  `go mod verify` aus und bricht bei abweichender Quellstruktur ab. Der originale
  Go-Modulcache wird nicht verändert. Nur die Kopie im Build-Ordner erhält eine
  lokale `replace`-Direktive.
- Die lokale HTML5-/XSS-URL-Scheme-Prüfung ignoriert jetzt auch eingebettete TAB-
  und CR-Zeichen, zusätzlich zu NUL und LF. Regressionen prüfen `java\\tscript:`,
  `java\\rscript:` und `java\\nscript:`.

## OpenWrt-Kompatibilität

- **OpenWrt 24.10 bleibt die verbindliche Mindestversion.**
- `go/go.mod` bleibt auf Go 1.22 als Modulziel; es wird keine Go-1.24-Toolchain
  und kein OpenWrt-25.12-Minimum eingeführt.
- Der Paketbau löst den Hostcompiler weiter über `lib/go-cross` für 24.10 auf.
  Der versionierte Go-Pfad neuerer Feeds bleibt zusätzlich unterstützt.
- Nach dem Dependency-Prepare ist `GOPROXY=off` aktiv; es werden keine weiteren
  unaufgelösten Module während des Compile-Schritts nachgeladen.

## Sicherheitsgrenzen

Die Go-Modulkennung bleibt v0.2.2 und liegt deshalb für Scanner, die nur
`go.mod` auswerten, weiterhin im von AIKIDO-2026-10324 markierten Bereich
0.1.0–0.2.3. Das ausgelieferte OpenWrt-Buildartefakt erhält den expliziten
Backport des betroffenen Parserverhaltens. Zusätzlich wird GHSA-974q-67pr-5pc2
für die beiden bekannten quadratischen Stringliteral-Scans gepatcht. Dies ist
kein vollständiges Upgrade auf v0.3.7 und kein Nachweis, dass jede Änderung
zwischen v0.2.2 und v0.3.7 übernommen wurde.

## Verifikation in dieser Umgebung

- `go test ./internal/traffic/libinjection`: bestanden (echte lokale XSS-/HTML5-
  Implementierung, einschließlich TAB-/CR-Regressionen).
- `make verify-openwrt-package`: bestanden.
- `make test-openwrt-package-build`: bestanden für `lib/go-cross` und
  versioniertes Host-Go-Layout. Der Test verwendet eine temporäre API-Fixture,
  nicht die echte externe SQLi-Bibliothek; sie wird nicht ins Release kopiert.
- Der echte Moduldownload und `go mod verify` gegen v0.2.2 konnten hier wegen
  nicht erreichbarem Go-Modulproxy nicht ausgeführt werden. Damit ist auch kein
  echter OpenWrt-SDK-/IPK-Build bestätigt.

## Upstream-Quellen

- AIKIDO-2026-10324: https://intel.aikido.dev/cve/AIKIDO-2026-10324
- MySQL Scientific-Notation-Fix: https://github.com/corazawaf/libinjection-go/pull/74
- Linear-Parsing-Fix / GHSA-974q-67pr-5pc2: https://github.com/corazawaf/libinjection-go/pull/133
- XSS TAB-/CR-Fix in Upstream v0.3.7: https://github.com/corazawaf/libinjection-go/releases/tag/v0.3.7
