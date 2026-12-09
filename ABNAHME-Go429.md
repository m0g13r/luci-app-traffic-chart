# Go429 – Abnahmeprotokoll

## Build und statische Prüfung

| Prüfung | Ergebnis |
|---|---|
| `GOPROXY=off GOSUMDB=off go build ./...` | Bestanden |
| `GOPROXY=off GOSUMDB=off go vet ./...` | Bestanden |
| `GOPROXY=off GOSUMDB=off go test ./... -run '^$'` | Bestanden – alle Testpakete kompilieren |
| Gezielte `internal/traffic`-Regressionen für Native-DPI, nDPI-Kompatibilität, Netify, SSH und TLS | Bestanden |
| `TestEnsureTrafficChartConfig` | Bestanden – neue Konfiguration enthält keine `dpi_risks`-Option |
| OpenWrt-Paketverifier und Dependency-Verifier | Bestanden |
| OpenWrt-SDK-Wrapper-Mocktest | Bestanden – Mock-IPKs für mipsel_24kc erzeugt; kein echter SDK-Build |
| Shell-Syntaxprüfung `sh -n scripts/*.sh` | Bestanden |
| Statischer Linux/ARMv7-EABI5-Build | Bestanden |

## Nicht vollständig abgenommen

- Der vollständige Lauf `go test ./... -count=1` überschreitet das äußere
  Laufzeitlimit innerhalb der umfangreichen `internal/traffic`-Shell-/BusyBox-
  Integrationen. Er wird nicht als bestanden gewertet.
- `test-openwrt-package-build.sh` baute den AMD64-Zweig; der folgende ARM-Mock-
  Zweig wurde durch das äußere Zeitlimit beendet.
- `test-openwrt-target-matrix.sh` lief bis ARM64 und ARM und begann den i386-
  Zweig; die Gesamtmatrix wurde durch das äußere Zeitlimit beendet.
- Kein vollständiger OpenWrt-SDK-Build und kein echter IPK-Build mit einem
  vollständigen SDK/Buildroot wurden durchgeführt.
- Kein Router-Live-Test, Capture-Test unter Last oder NSS-/Kernel-Hardwaretest.

## ARMv7-Artefakt

`bin/trafficchartd-go429-armv7` ist ein statisch gelinktes ARM-EABI5-Binary
mit 6.488.216 Byte. SHA-256:

`12fcdfda9eada2d45f7c7395f946acf96e698188884d27a43ff79590267914ef`

Zum Go428-Binary (7.662.864 Byte) ist es um 1.174.648 Byte bzw. 15,33 % kleiner.
Daraus wird kein CPU- oder Laufzeitgewinn abgeleitet.
