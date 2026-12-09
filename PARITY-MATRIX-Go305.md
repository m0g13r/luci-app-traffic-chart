# Paritätsmatrix Go305 – OpenWrt 24.10+ Plattformunterstützung

| Bereich | Status | Nachweis / Grenze |
|---|---|---|
| Paket ohne Gerätebindung | Implementiert | Kein `BOARD`, `SUBTARGET`, SoC- oder Routermodell-Limit im Paketbuild. |
| OpenWrt-Mindeststand | Implementiert | Generischer SDK-Builder akzeptiert OpenWrt 24.10 und neuere Releases/Snapshots. |
| Architekturfreigabe | Feed-gebunden | `DEPENDS` wertet `GO_ARCH_DEPENDS` des aktiven OpenWrt-Go-Feeds aus. |
| GOOS/GOARCH/ABI | Feed-gebunden | ABI-Werte werden aus der SDK-Konfiguration/Feed-Makros übernommen, nicht festgesetzt. |
| 11 OpenWrt-24.10-Architektur-Selektoren | Cross-build-verifiziert | aarch64, arm, i386, i686, loongarch64, mips, mips64, mips64el, mipsel, riscv64, x86_64. |
| Linux/386 `setsockopt` | Implementiert | Verwendet `socketcall(2)`/Subcall 14 statt eines nicht vorhandenen direkten Syscall-Selectors. |
| ABI-Varianten ARMv6/v7 und x86 softfloat | Cross-build-verifiziert | Zusätzliche Builds mit `GOARM=6`, `GOARM=7` und `GO386=softfloat`. |
| MIPS/MIPS64 hardfloat | Nicht separat verifiziert | Die Hauptmatrix prüft softfloat; Hardfloat-Builds überschritten das lokale Zeitfenster. |
| Direkte Runtime-Abhängigkeiten | Dokumentiert/geprüft | `luci-base`, `sqm-scripts`, `kmod-nft-core`, plus Go-Feed-Architekturfilter. |
| Transitive Kernel-/Framework-Abhängigkeiten | Feed-/Kernel-gebunden | Werden von passenden OpenWrt-Feeds und Kernelpaket-Metadaten aufgelöst. |
| DNS-Redirect-Kernelmodule | Optional | `kmod-nft-fib` und `kmod-nft-nat` nur über das optionale Metapaket. |
| Echter SDK-/IPK-Build für jedes Target | Offen | Orchestrierungs-Mock bestanden; echte Release-IPKs nicht in dieser Umgebung erzeugt. |
| Live-Hardware-/Kernel-/Treiberabdeckung | Offen | Cross-Builds ersetzen keine Installation/Tests auf allen OpenWrt-Geräten. |
| Targets außerhalb `GO_ARCH_DEPENDS` | Nicht freigegeben | Der Go-Daemon wird nur für Architekturen angeboten, die der OpenWrt-Go-Feed freigibt. |

## Verifikation

- `go build ./...`, `go vet ./...`: **PASS**.
- Fokussierte HTTP-Regression: **PASS**.
- `go test ./... -run '^$'`: **PASS**.
- OpenWrt-Paket-/Dependency-/Layout-Verifier: **PASS**.
- Legacy- und versionierter Host-Go-Paketbuild-Mock: **PASS**.
- Generischer SDK-Orchestrierungs-Mock: **PASS** (Test-Fixtures, kein echter IPK-Build).
- CGO-freie Cross-Build-Matrix für alle elf OpenWrt-24.10-`GO_ARCH_DEPENDS`-
  Selektoren: **PASS**.
- Vollständige `go test ./...`-Suite, realer SDK-Build und Live-Hardwaretests:
  nicht als bestanden behauptet.

## Supportdefinition

Das Paket ist nicht auf ein Gerät oder Board beschränkt. Seine
Architekturverfügbarkeit wird absichtlich durch die vom jeweiligen OpenWrt-Go-
Feed definierte `GO_ARCH_DEPENDS`-Liste begrenzt. Eine beliebige OpenWrt-
Plattform außerhalb dieser Liste wird nicht künstlich durch einen ungeprüften
Go-ABI-Wert freigeschaltet.
