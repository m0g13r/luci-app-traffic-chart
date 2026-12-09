# Go441 – Abnahmeprotokoll

## Umfang

- Map-Vorallokationshinweis wird beim Erzeugen der Conntrack-Staging-Map in
  `highWaterCount` übernommen.
- Regression für den Lastverlauf 3.000 → 1.000 → 256 → 64 Einträge; der neue
  Fall lief zusätzlich fünfmal gezielt und deterministisch durch.
- Vorhandene Go440-Regressionsfälle für großen Lastabfall und kleine
  Schwankungen bleiben enthalten.
- Öffentliche Flow-Struktur und Daten-/Erkennungsschnittstellen unverändert.

## Verifikation

- Vollständige Go-Suite: **4.559 PASS, 6 SKIP, 0 FAIL**, Exitcode 0.
  - `traffic-chart-go/cmd/trafficchartd`: 27 PASS
  - `traffic-chart-go/internal/traffic`: 4.532 PASS, 6 SKIP
- `go build -p=1 ./...`: bestanden
- `go vet -p=1 ./...`: bestanden
- OpenWrt-Rezept- und Dependency-Verifikation: bestanden
- SDK-Wrapper-Mock: bestanden; Mock-IPKs wurden für den simulierten
  `mipsel_24kc`-Targetpfad erzeugt. Dies ist kein echter SDK-/Gerätebuild.
- OpenWrt-Package-Build-Mock: bestanden für Legacy-Host-Go/amd64 und
  versioniertes Host-Go/ARM-GOARM=5. Der Mock erzeugt kein echtes IPK.
- Statischer ARMv7-EABI5-Build: erstellt; SHA-256-Prüfung bestanden.

## Nicht ausgeführt

Kein echter OpenWrt-24.10.6-SDK-/IPK-Build, keine Installation auf einem
Netgear-R7800 und kein Router-Live-/NSS-/Kernel-Test. Kein Prozess-RSS- oder
physischer RAM-Benchmark; die Retention-Regression prüft Cache-Referenzen und
Backing-Array-Kapazitäten im Go-Testprozess.
