# Go252 – DHCP-Resolver-Startdiagnose wie im Shell-Original

Go252 schließt eine in Go251 ausdrücklich dokumentierte Diagnose-Lücke. Die
automatisch ermittelten DNS-Resolver wurden bereits in `Config.DNSResolvers`
übernommen; es fehlte jedoch die beim Start vom Shell-Aggregator erzeugte
Syslog-Meldung:

```text
DNS resolvers announced by DHCP: ...
```

## Portierung

- `LoadConfig()` liest die DHCP-UCI-Sektionen einmal und verwendet sie sowohl
  für die bestehende Resolver-Konfiguration als auch für die Startdiagnose.
- Der Diagnosepfad bildet die Ausgabe des Original-AWK-Blocks separat ab.
  Er erhält die rohe Schreibweise (insbesondere IPv6-Groß-/Kleinschreibung),
  übernimmt die unterschiedlichen Filterregeln von `dhcp_option` und
  odhcpd-`dns`, sortiert byteweise und entfernt Duplikate wie `sort -u`.
- Die Meldung wird nur bei `DNS_AUTO_RESOLVERS=1` und mindestens einem
  passenden Token ausgegeben. Wie im Original ist `logger -t trafficchart`
  best-effort, stderr wird unterdrückt und das abschließende Leerzeichen aus
  `tr '\n' ' '` bleibt erhalten.
- Die für DNS-Matching verwendeten Resolveradressen werden weiterhin durch
  `netip.ParseAddr` validiert und normalisiert. Der Log-Reproduktionspfad ändert
  diese fachliche Konfiguration nicht.

## Differential- und Regressionstests

- `TestDHCPResolverAnnouncementMatchesShippedUCIShowAWK` extrahiert den
  unveränderten AWK-Block aus `traffic-chart_original/trafficchart-agg` und
  vergleicht seine sortierte Ausgabe mit dem Go-Logparser. Abgedeckt sind
  Optionen, Fallunterscheidung, Whitespace-/Token-Grenzen, ungültige Werte,
  `0.0.0.0`, IPv6-Schreibweise und Duplikate.
- `TestLoadConfigLogsAutomaticallyAnnouncedDHCPResolvers` prüft den wirklichen
  `LoadConfig()`-Pfad einschließlich Logger-Argumenten und DNS-Konfiguration.
- `TestLoadConfigDoesNotLogDHCPResolversWhenDetectionDisabled` prüft den
  deaktivierten Schalter.

## Verifikation

- Neue DHCP-AWK-Differential- und `LoadConfig`-Tests: PASS.
- Die drei neuen Testgruppen mit `-race`: PASS.
- `go test ./... -run '^$' -count=1` (vollständige Testkompilierung): PASS.
- `go vet ./...` und `go build ./...`: PASS.
- Statische CGO-freie Cross-Builds: amd64, arm64, ARMv7 und
  MIPSLE/softfloat: PASS.
- `make verify-layout`, `make test-openwrt-package-build` und
  `make test-r7800-sdk-script`: PASS. Die Paket-Build-Mocks prüfen beide
  Toolchain-Verzeichnislayouts und den R7800-ARMv7-Build; sie erstellen kein
  IPK.
- `sh -n` für Init-/SQM-Adapter und Skripte sowie `node --check` für beide
  LuCI-JavaScript-Dateien: PASS.
- `make test-isolated` wurde versucht, aber nach 240 Sekunden vom äußeren
  Ausführungslimit beendet. `cmd/trafficchartd` hatte bestanden; für das große
  `internal/traffic`-Paket liegt aus diesem Lauf kein Gesamtergebnis vor. Der
  vollständige Normal- und Race-Suite-Lauf wird daher nicht als PASS gezählt.

## Weiterhin offene Release-Punkte

- Echter OpenWrt-24.10.6-SDK-/IPK-Build und Installation auf dem R7800.
- Live-Abnahme der DNS-FIB-/REDIRECT-Funktion mit den passenden Kernelmodulen.
- Qualcomm-NSS/PPE-Abnahme auf der Zielhardware.
- Projektweite Lizenzklärung; `PKG_LICENSE:=NOASSERTION` bleibt bestehen.
- Vollständige funktionale 1:1-Parität des Gesamtsystems ist weiterhin nicht
  belegt.
