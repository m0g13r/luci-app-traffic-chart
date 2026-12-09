# Go253 – WAN-Readiness wie jsonfilter und BusyBox-ash

Go253 korrigiert den WAN-Ready-Check des NSS-SQM-Adapters. Das Shell-Original
fragt ausschließlich `ipv4-address[0].address` und `ipv6-address[0].address`
mit `jsonfilter` ab und prüft das Ergebnis über `[ -n "$value" ]`.

## Portierte Semantik

- Go berücksichtigt jetzt nur das jeweils erste IPv4- und IPv6-Adressobjekt.
  Eine spätere Adresse darf den WAN-Start nicht vorzeitig als bereit markieren,
  wenn der erste Eintrag leer ist.
- Die Leerprüfung normalisiert Whitespace nicht. Leerzeichen und CR bleiben
  nichtleere Werte wie bei `test -n`.
- Nachgestellte LF-Zeichen werden entfernt, weil `jsonfilter`-Ausgabe in einer
  Shell-Command-Substitution landet, die nachgestellte Newlines entfernt.
- Die bestehende Entscheidung „IPv4 **oder** IPv6 vorhanden“ bleibt erhalten;
  das `up`-Flag ist kein zusätzliches Ready-Kriterium, sobald eine Adresse
  vorliegt.

## Differential- und Regressionstests

- `TestNSSNetworkStatusReadinessMatchesShellFirstAddressQueries` extrahiert
  `check_wan()` zur Laufzeit aus dem unveränderten
  `traffic-chart_original/nss-trafficchart.qos` und führt die Originalfunktion
  unter BusyBox-ash aus. `ubus` und `jsonfilter` werden für die Testdaten
  gemockt; `sleep` wird beschleunigt, während BusyBox-`head` erhalten bleibt.
  `sqm_debug`/`sqm_warn` liefern nur die READY-/TIMEOUT-Marker. Der
  `jsonfilter`-Kompatibilitätsstub nutzt `jq` ausschließlich im
  Test-Harness, nicht zur Laufzeit.
- `TestNSSNetworkStatusReadinessMatchesShellFirstAddressChecks` deckt zusätzlich
  leere erste Arrayelemente mit späteren Werten, IPv4/IPv6-Kombinationen,
  Whitespace, CR, LF-Abschneidung und `up=false` bei vorhandener Adresse ab.
- Die bisherigen `TestParseNSSNetworkStatusRecognizesEitherAddressFamily`
  und PPPoE-/Logical-Interface-Tests bleiben bestehen.

## Verifikation

- Vollständige NSS-Testgruppe (`go test ./internal/traffic -run NSS`): PASS.
- Die fokussierten WAN-Ready-/Status-/PPPoE-/Interface-Tests bestehen normal
  und mit `-race`.
- `go test ./... -run '^$'`, `go vet ./...` und `go build ./...`: PASS.
- Statische CGO-freie Cross-Builds: amd64, arm64, ARMv7 und MIPSLE/softfloat:
  PASS.
- `make verify-layout`, `make test-openwrt-package-build` und
  `make test-r7800-sdk-script`: PASS. Die Paket-Mocks prüfen beide Go-Toolchain-
  Verzeichnislayouts sowie den R7800-ARMv7-Build, erzeugen aber kein IPK.
- `sh -n` für Init-/Buildskripte, BusyBox-`ash -n` für das NSS-SQM-Skript und
  `node --check` für beide LuCI-JavaScript-Dateien: PASS.
- `go test ./... -count=1 -timeout=220s` wurde ausgeführt, aber vom äußeren
  240-Sekunden-Ausführungslimit beendet. `cmd/trafficchartd` meldete PASS;
  für `internal/traffic` liegt aus diesem Lauf kein vollständiges Ergebnis
  vor. Der Gesamtlauf wird daher nicht als bestanden gewertet.
- Der vollständige Race-Gesamtlauf wurde nicht ausgeführt.
- Die Shell-Differentialtests laufen mit BusyBox `ash`; `jq` wird nur für die
  Test-Shim-Implementierung verwendet. Auf Hosts ohne BusyBox oder `jq` wird
  dieser Differentialtest nachvollziehbar übersprungen.

## Weiterhin offen

- Vollständige Projekttestsuite und Race-Gesamtlauf für diesen Versionsstand.
- Echter OpenWrt-24.10.6-SDK-/IPK-Build und Installation auf dem R7800.
- Live-Abnahme der DNS-FIB-/REDIRECT-Funktion sowie Qualcomm-NSS/PPE auf
  Zielhardware.
- Projektweite Lizenzklärung und vollständige funktionale 1:1-Parität des
  Gesamtsystems.
