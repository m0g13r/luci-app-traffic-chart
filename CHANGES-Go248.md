# CHANGES-Go248 – NETGEAR R7800 / OpenWrt 24.10.6 ARMv7 target

## Zielprofil

Der Quellstand ist auf die gemeldete Router-/Firmwarekombination ausgerichtet:

- NETGEAR Nighthawk X4S R7800 (`netgear_r7800`)
- OpenWrt 24.10.6, Build-ID `r29141-81be8a8869`
- LuCI-Zweig `openwrt-24.10`, gemeldeter Commit `26.301.70438~aa4865e`
- Target/Subtarget `ipq806x/generic`
- SoC `qcom-ipq8065`, CPU Cortex-A15
- OpenWrt-ABI `arm_cortex-a15_neon-vfpv4`
- Go `GOOS=linux`, `GOARCH=arm`, `GOARM=7`, CGO deaktiviert

## Behobener Zielarchitekturfehler

Das OpenWrt-24.10-Target-Makefile legt `ARCH:=arm`, `CPU_TYPE:=cortex-a15`
und `CPU_SUBTYPE:=neon-vfpv4` fest. Die veröffentlichte 24.10.6-
`config.buildinfo` enthält `CONFIG_TARGET_ipq806x=y`,
`CONFIG_TARGET_ipq806x_generic=y` und das R7800-Geräteprofil, aber keinen
`CONFIG_CPU_TYPE`-Wert. Das OpenWrt-24.10-Go-Feed liest `CONFIG_CPU_TYPE` aus
und verwendet bei leerem Wert `GOARM=5`. Das wäre zwar ein konservativer ARM-
Baseline-Build, würde aber den Cortex-A15 unnötig auf ARMv5 zurückstufen.

`go-toolchain.mk` überschreibt den Wert deshalb nur für
`BOARD/SUBTARGET=ipq806x/generic` und `GO_ARCH=arm` mit `GOARM=7`. Andere
Targets behalten ihre ursprüngliche OpenWrt-Go-Feed-Einstellung. Die
Toolchain-Kompatibilität `lib/go-cross` für 24.10 und `lib/go-<Version>` für
neuere Feeds bleibt erhalten; Spectre-Flags für unterstützte Architekturen
bleiben ebenfalls unverändert.

## OpenWrt SDK

Das offizielle OpenWrt-24.10.6-Verzeichnis `targets/ipq806x/generic/` listet
die R7800-Images und dieses SDK:

`openwrt-sdk-24.10.6-ipq806x-generic_gcc-13.3.0_musl_eabi.Linux-x86_64.tar.zst`

Größe 205049.6 KB; veröffentlichte SHA-256:

`fd24149541c625d44476420fed2d173cf13ae78e0a36d3cdae07fde18e15ad8c`

`openwrt/r7800/build-sdk.sh` prüft die Target-/CPU-/Device-Definitionen und
pinnt die Feeds: OpenWrt-24.10.6-Pakete (`ef7746c5...`) sowie den vom Benutzer
genannten LuCI-Branch-Commit `aa4865e8...`. Es installiert `golang/host`,
`sqm-scripts` und `luci-base`, startet `make package/traffic-chart/compile V=s`
und meldet danach die erzeugten IPKs. Der SDK-Download wurde in dieser
Containerumgebung versucht, war aber nicht abrufbar; folglich wurde in dieser
Sitzung kein echter SDK-/IPK-Build durchgeführt.

Die offizielle 24.10.6-Kernelmodulablage für `ipq806x/generic` ist ebenfalls
verifiziert: Kernelpaket-ABI `6.6.127-1-8afb4ce0d41d73af16c84fc453419e14`.
Sie enthält `kmod-nft-fib`, `kmod-nft-nat`, `kmod-nft-core` und
`kmod-nf-conntrack` für `arm_cortex-a15_neon-vfpv4`. Der Host-Container-SKIP
für `nft_fib` ist deshalb nicht als R7800-Kernel-Blocker zu interpretieren.

## Tests und Verifikation

- `go/scripts/verify-openwrt-package.sh`: prüft Toolchain-Layout, Spectre-
  Policy sowie den isolierten ARMv7-Override (GOARM 5 → 7 nur auf
  `ipq806x/generic`).
- `go/scripts/test-openwrt-package-build.sh`: führt die unveränderten
  `Build/Prepare`-/`Build/Compile`-Makros der Paketregel gegen lokale
  Buildroot-Stubs aus: `go-cross`, `go-1.27` und ein R7800-/ARMv7-Profil.
  Für den ARMv7-Fall protokolliert ein Compiler-Wrapper die tatsächlich
  übergebenen Werte `GOARCH=arm` und `GOARM=7`; `readelf` bestätigt
  `Machine: ARM`. Go-ELFs liefern hier keine verlässliche
  `.ARM.attributes`-Sektion. Der Mock baut ausdrücklich kein IPK.
- `go/scripts/test-r7800-sdk-script.sh` prüft das SDK-Skript mit einem
  SDK-förmigen Mock einschließlich Feed-Pinning, IPK-Erkennung, Fehlerpfad-
  Cleanup und Wiederherstellung einer vorhandenen `feeds.conf`.
- `make -C go verify-layout`, `go vet ./...`, nativer Build und Shell-/LuCI-
  Syntaxprüfungen werden separat ausgeführt.
- Vollständige isolierte normale und Race-Testsuite in Go248: nicht erneut
  bestätigt. Ein neuer `go test ./...`-Versuch wurde nach 300 Sekunden vom
  äußeren Laufzeitlimit beendet; das Paket `cmd/trafficchartd` hatte bestanden,
  die Gesamtsuite blieb unbestätigt. Letzter vollständiger Normal-/Race-Nachweis
  bleibt Go245 (je 2.638 PASS, 1 Kernel-Feature-SKIP, 0 FAIL).

## Noch offene Release-Punkte

- Echter SDK-/IPK-Build mit dem oben referenzierten offiziellen SDK.
- Installation und Live-Funktionstest auf dem R7800 mit exakt gemeldeter
  OpenWrt-/LuCI-Firmware.
- `nft_fib`-/REDIRECT-Live-Abnahme (DNS-Redirect-Paket weiterhin optional).
- Qualcomm NSS/PPE-Abnahme von `nss_ifb`, `nsstbl` und `nssfq_codel`.
- Projektweite Lizenzklärung; `PKG_LICENSE:=NOASSERTION` bleibt offen.
