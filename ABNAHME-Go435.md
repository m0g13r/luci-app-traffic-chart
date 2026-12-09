# Go435 – Abnahmeprotokoll

## Ergebnis

Go435 korrigiert Testharness- und Lifecycle-Probleme, die frühere vollständige
Testläufe entweder bis nahe ans äußere Zeitlimit gebracht oder mit einem
reproduzierbaren `testing: t.Setenv called after t.Parallel`-Panic beendet
haben. Die produktive DPI-/GTP-Erkennung bleibt unverändert; der RPC-Pollwert
bleibt produktiv eine Sekunde.

## Geänderte Tests

- Der DNS-Shell-Oracle-Aufruf besitzt ein Zehn-Sekunden-Limit. Bei Timeout wird
  die gesamte Prozessgruppe beendet, damit BusyBox-AWK-Kinder nicht verwaisen.
- Die umfangreichen Seed-Subtests erzeugen keine ungebremsten parallelen
  BusyBox-Prozesse mehr.
- Der IPv6-LAN-Prefix-Seed-Test läuft seriell, weil er `t.Setenv` verwendet;
  damit verschwindet der Go-Test-Panic aus `t.Parallel` plus globalem Env-Write.
- Der RPC-Reset-End-to-End-Test prüft weiter 24 Poll-Schritte, beschleunigt aber
  nur die Testausführung. Der Produktivwert bleibt `1s`.

## Validierung

| Prüfung | Ergebnis |
|---|---|
| `go build ./...` | Bestanden; in der Abschlussprüfung erneut ausgeführt |
| `go vet ./...` | Bestanden; in der Abschlussprüfung erneut ausgeführt |
| `TestNativeGTPMapLookupPreservesZeroPortForwardTuple` | Bestanden; gezielter Abschlusslauf |
| `TestNativeDPIMapDoesNotOverrideConcreteDomainApp` | Bestanden; gezielter Abschlusslauf |
| IPv6-LAN-Prefix-Differentialtest | Bestanden: alle 120 Seeds; seriell, ohne `t.Setenv`/`t.Parallel`-Panic |
| RPC-Reset-E2E | Bestanden: alle 24 Poll-Schritte; Test-Harness beschleunigt, Produktionsintervall weiter 1 s |
| Vollständige Go-Testsuite | Bestanden: 4.512 PASS, 6 SKIP, 0 FAIL; 172,038 s; `go test -json ./... -count=1 -timeout=20m -parallel=4` mit Exitcode 0 |
| OpenWrt-Rezept-/Dependency-Verifier | Bestanden; Abschlusslauf erneut ausgeführt |
| SDK-Wrapper-Mock | Bestanden; erzeugte Mock-IPK-Dateien für MIPSel-Target. Kein echter SDK-Build |
| Paket-Build-Mock | Bestanden; Legacy- und versionierter Host-Go-Pfad, amd64- und ARM-Zweig. Kein echtes IPK |
| ARMv7-Cross-Build | Bestanden; statisches Linux/ARM EABI5-Binary mit `GOARM=7`; SHA-256 geprüft |
| Echter OpenWrt-SDK-/IPK-Build | Nicht durchgeführt: offizieller SDK-Download scheitert in dieser Umgebung bereits an DNS-Auflösung (`Could not resolve host: downloads.openwrt.org`) |
| Router-Live-Test | Nicht durchgeführt: kein verbundener R7800 und kein freigegebener SSH-/Gerätezugang in dieser Umgebung |

## Zielplattform und Grenzen

Das bekannte Ziel aus dem Projektprofil ist der **Netgear R7800** mit OpenWrt
24.10.6, `ipq806x/generic`, Qualcomm IPQ8065 und ABI
`arm_cortex-a15_neon-vfpv4`. Der ARM-Build wird mit `GOARCH=arm`, `GOARM=7`
erstellt. Der frühere Hinweis auf `ramips/mt7621` war falsch und ist hiermit
korrigiert.

Der SDK-Wrapper-Mock prüft nur die Build-Orchestrierung und erzeugt ausdrücklich
Mock-IPKs. Er belegt weder die echte Paketkompilierung mit der SDK-Toolchain
noch die Installation oder Laufzeit auf dem R7800. Diese beiden externen
Abnahmeschritte bleiben offen; es wird kein erfolgreicher Hardwaretest
behauptet.

## Upgrade

OpenWrt-Paketversion: `435`. Go435 verwendet dieselben Flow-/DPI-/GTP-
Persistenzformate wie Go434; eine Datenmigration ist nicht erforderlich.
