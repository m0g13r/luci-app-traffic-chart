# Go368 – vollständiger XSS-URL-Scheme-Entity-Backport bei OpenWrt 24.10

Go368 ergänzt im lokalen HTML5-/XSS-URL-Scheme-Checker die beiden benannten
WHATWG-Zeichenreferenzen, die upstream in libinjection-go v0.3.7 für die
URL-Präfixprüfung ergänzt wurden:

- `&Tab;` wird als TAB behandelt.
- `&NewLine;` wird als LF behandelt.

Die Dekodierung ist absichtlich case-sensitive und verlangt das Semikolon,
entsprechend der Upstream-Tabelle. Die Zeichen werden anschließend wie rohe
und numerisch kodierte TAB-/LF-/CR-Zeichen bei der URL-Scheme-Normalisierung
übersprungen. Regressionen prüfen beide Angriffsformen sowie nicht unterstützte
Schreibweisen (`&tab;`, `&Tab`), die nicht als diese WHATWG-Referenzen dekodiert
werden.

## OpenWrt-Kompatibilität

**OpenWrt 24.10 bleibt verbindliches Mindestziel.** `go/go.mod` bleibt auf
`go 1.22`; OpenWrt 24.10s Go-1.23-Hostcompiler wird weiter über
`lib/go-cross/bin/go` angesprochen. Neuere versionierte Toolchain-Layouts
bleiben optional unterstützt. Es gibt keine OpenWrt-25.12-Untergrenze und keine
Anhebung der Go-Toolchain-Anforderung.

Für die externe SQLi-Bibliothek bleibt `github.com/corazawaf/libinjection-go`
auf v0.2.2 gepinnt. `Build/Prepare` lädt sie mit aktivierter Go-Checksum-
Database (SumDB) und dem vorhandenen `go.sum`, prüft den Cache mit
`go mod verify`, kopiert die Originalquelle in den isolierten Paket-Build-Ordner
und wendet dort PR #74 (unvollständige MySQL-Scientific-Notation) sowie PR #133 /
GHSA-974q-67pr-5pc2 (lineares SQLi-Stringliteral-Parsing) an. Der globale
Go-Modulcache bleibt unverändert. Der Compile-Schritt läuft danach offline
(`GOPROXY=off`) mit lokaler `replace`-Direktive.

Die Modulkennung bleibt v0.2.2 und liegt deshalb für rein versionsbasierte
SCA-Scanner weiterhin im advisory-betroffenen Versionsbereich. Die Backports
sind gezielte Quellkorrekturen und kein vollständiges Upgrade auf v0.3.7.

## Verifikation und Grenzen

Bestanden:

- `go test ./internal/traffic/libinjection -count=1` einschließlich roher,
  numerischer und benannter TAB-/LF-/CR-URL-Scheme-Fälle.
- `go test internal/traffic/native_dpi_sqli_hardening.go internal/traffic/native_dpi_sqli_hardening_test.go -count=1`.
- `go vet ./internal/traffic/libinjection`.
- `go/scripts/verify-openwrt-package.sh`.
- `go/scripts/test-openwrt-package-build.sh`: Build/Prepare, lokaler SQLi-Patch
  und Daemon-Compile-Mock für `lib/go-cross` sowie versionierten Host-Go-Pfad.
- `go/scripts/test-openwrt-sdk-script.sh`: SDK-Orchestrierungsmock mit SDK
  24.10.6, Paketversion 368 und simulierten IPK-Dateien.

Nicht bestätigt:

- `go test ./... -run '^$'` stoppt vor der Testkompilierung, weil
  `github.com/corazawaf/libinjection-go v0.2.2` nicht im lokalen Modulcache liegt
  und `GOPROXY=off` in dieser Umgebung keinen Download erlaubt.
- Der echte Moduldownload, `go mod verify` gegen die echte v0.2.2-Quelle, die
  Anwendung der SQLi-Patches auf diese echte Quelle, SQLi-Integrationstests,
  der 11-Architektur-Cross-Build und ein echter OpenWrt-24.10-SDK-/IPK-Build
  konnten wegen des nicht erreichbaren Go-Modulproxys nicht abgenommen werden.
- Der Paket-Build-Mock verwendet eine temporäre Test-Fixture einschließlich
  API-Stub; dieser Stub wird nicht in den Quellbaum oder das Release kopiert.
  Er beweist Build-Orchestrierung, aber keine SQLi-Erkennungsfunktion.
- Router-/NSS-Hardwareabnahme bleibt offen.

## Upstream-Referenzen

- https://github.com/corazawaf/libinjection-go/pull/74
- https://github.com/corazawaf/libinjection-go/pull/133
- https://github.com/corazawaf/libinjection-go/releases/tag/v0.3.7
- https://intel.aikido.dev/cve/AIKIDO-2026-10324
- https://github.com/corazawaf/libinjection-go/security/advisories/GHSA-974q-67pr-5pc2
- https://github.com/corazawaf/libinjection-go/security/advisories/GHSA-3xx6-w25q-cx8h
