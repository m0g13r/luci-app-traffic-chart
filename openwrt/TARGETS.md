# OpenWrt-Zielarchitekturen (OpenWrt 24.10+)

Das Paket ist board- und geräteunabhängig. `openwrt/package/traffic-chart/Makefile`
übernimmt die Zielarchitektur und ABI-Parameter aus dem aktiven OpenWrt Go Feed
(`lang/golang/golang-values.mk`) und setzt die upstream definierte Variable
`GO_ARCH_DEPENDS` als Installationsbedingung. Es gibt keine `BOARD`- oder
`SUBTARGET`-Sonderbehandlung im Paket.

## Von OpenWrt 24.10 `GO_ARCH_DEPENDS` freigegebene ARCH-Werte

Die OpenWrt-24.10-Go-Feeddefinition verwendet:

```make
GO_ARCH_DEPENDS:=@(aarch64||arm||i386||i686||loongarch64||mips||mips64||mips64el||mipsel||riscv64||x86_64)
```

Die Go-Zielnamen werden vom Feed folgendermaßen normalisiert:

| OpenWrt `ARCH` | Go `GOARCH` | Zusatzparameter aus dem Feed |
|---|---|---|
| `aarch64` | `arm64` | Go-Default in 24.10; neuere Feeds können `GOARM64` setzen |
| `arm` | `arm` | `GOARM` nach `CONFIG_CPU_TYPE`; wenn nicht ermittelbar, konservatives `5` |
| `i386` | `386` | `GO386` nach x86-CPU-Konfiguration |
| `i686` | `386` | `GO386` nach x86-CPU-Konfiguration |
| `loongarch64` | `loong64` | Go-Default |
| `mips` | `mips` | `GOMIPS=hardfloat` oder `softfloat` nach `CONFIG_HAS_FPU` |
| `mips64` | `mips64` | `GOMIPS64=hardfloat` oder `softfloat` nach `CONFIG_HAS_FPU` |
| `mips64el` | `mips64le` | `GOMIPS64=hardfloat` oder `softfloat` nach `CONFIG_HAS_FPU` |
| `mipsel` | `mipsle` | `GOMIPS=hardfloat` oder `softfloat` nach `CONFIG_HAS_FPU` |
| `riscv64` | `riscv64` | Go-Default |
| `x86_64` | `amd64` | `GOAMD64=v1` |

Architekturen, die Go zwar möglicherweise kennt, die aber nicht in `GO_ARCH_DEPENDS`
stehen, werden durch das OpenWrt-Paket nicht als unterstützt deklariert. Beispiele
sind `powerpc64`, `armeb`, `ar71xx`-Legacy-Bezeichnungen oder `mips64r6`-Sonderpfade.
Die Upstream-Feedliste und das jeweilige Target-Makefile sind maßgeblich; die
Projektdatei erfindet keine zusätzlichen ABI-Aliase.

## Toolchain- und ABI-Regeln

- `GOOS` kommt vom OpenWrt-Feed und ist `linux`.
- `GOARCH` und architekturspezifische ABI-Variablen kommen vom aktiven Feed.
- `CGO_ENABLED=0` ist für den Daemon festgelegt; dadurch ist keine target-spezifische
  C-Cross-Compiler-/libc-Verlinkung nötig.
- OpenWrt 24.10 installiert den Host-Go-Compiler unter
  `$(STAGING_DIR_HOSTPKG)/lib/go-cross/bin/go`. Neuere Feeds wählen einen
  versionierten Pfad über `GO_HOST_VERSION`; beide Layouts werden unterstützt.
- Es wird kein `GOARM`, `GOARM64`, `GOMIPS` oder sonstiger CPU-Wert anhand eines
  Routermodells überschrieben.
- Build-SDK, Packages-Feed, LuCI-Feed, Toolchain und Kernelpakete müssen zur
  gleichen OpenWrt-Release-/SDK-Konfiguration gehören.

## Reproduzierbare lokale Prüfung

```sh
make -C go verify-openwrt-package
make -C go test-openwrt-package-build
make -C go test-openwrt-target-matrix
```

Die Target-Matrix baut den Daemon als CGO-freies Linux-Binary für alle elf
`GO_ARCH`-Werte der OpenWrt-24.10-Freigabeliste. Das prüft Cross-Kompilierbarkeit,
aber ersetzt keinen realen SDK/IPK-Build für jedes Target und keinen Live-Test
auf jedem Gerät.

## SDK-Build

Mit einem SDK ab OpenWrt 24.10, dessen Feedkonfiguration zum Firmwarestand passt:

```sh
./openwrt/build-sdk.sh /path/to/extracted-openwrt-sdk
```

Die generische Buildroutine liest keine Board- oder Geräte-ID ein und installiert
keine gerätespezifischen Kernelmodule. Sie verwendet die Feedkonfiguration des
übergebenen SDK.
