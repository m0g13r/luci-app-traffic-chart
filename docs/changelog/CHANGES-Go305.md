# Go305 – plattformunabhängiger OpenWrt-Paketbuild ab 24.10

Go305 entfernt die frühere Board-/CPU-ABI-Sonderbehandlung aus der aktiven
Paketdefinition. Das Haupt-IPK ist nicht mehr an einen Router, SoC, `BOARD`,
`SUBTARGET`, Kernel-ABI oder eine bestimmte SDK-Instanz gebunden. Es verwendet
die Architekturfreigabe und alle ABI-Parameter aus dem OpenWrt-Go-Feed, der zum
jeweiligen OpenWrt-Build gehört.

## OpenWrt-Zielvertrag

- Mindestversion für den generischen SDK-Builder: OpenWrt 24.10.
- Build-SDK, Packages-Feed, LuCI-Feed, Toolchain und Kernelpakete müssen aus
  demselben Firmware-/Release-Kontext stammen.
- Das Paket übernimmt `GO_ARCH_DEPENDS` aus
  `lang/golang/golang-values.mk`; es kopiert keine feste Geräteliste in die
  Paketdefinition.
- `GOOS`, `GOARCH` und die ABI-Einstellungen wie `GOARM`, `GO386`, `GOMIPS`,
  `GOMIPS64`, `GOARM64` und `GORISCV64` werden aus dem aktiven Feed bezogen und
  in den Build übergeben. Es gibt keine Board-/SoC- oder pauschale `GOARM=7`-Vorgabe.
- Die Go-Feed-Architekturfreigabe ist die maßgebliche Grenze: Targets, deren
  OpenWrt-`ARCH` nicht in `GO_ARCH_DEPENDS` vorkommt, werden nicht fälschlich
  als Go-Buildziele deklariert.

Die OpenWrt-24.10-Go-Feedliste enthält elf `ARCH`-Selektoren: `aarch64`, `arm`,
`i386`, `i686`, `loongarch64`, `mips`, `mips64`, `mips64el`, `mipsel`, `riscv64`
und `x86_64`. Mehrere OpenWrt-Boards teilen jeweils denselben Architekturwert.
Der Paketbuild folgt dem Feed und nicht einer einzelnen Board-Konfiguration.
Die Liste und Normalisierung stehen in `openwrt/TARGETS.md`.

## Build-/Paketabhängigkeiten

Die direkten Laufzeitabhängigkeiten des Haupt-IPK bleiben:

- `luci-base`
- `sqm-scripts`
- `kmod-nft-core`
- der vom OpenWrt-Go-Feed ausgewertete Architekturfilter `GO_ARCH_DEPENDS`

Die Laufzeitabhängigkeiten von `luci-base`, `sqm-scripts` und `kmod-nft-core`
sowie die optionalen DNS-Redirect-Kernelpakete sind in
`openwrt/DEPENDENCIES.md` getrennt nach direkt/transitiv/optional dokumentiert.
Kernelabhängige IPKs werden vom SDK und dem Paketmanager der jeweiligen
OpenWrt-Zielkonfiguration auf die passende Kernelversion abgestimmt.

`openwrt/build-sdk.sh` baut mit einem übergebenen OpenWrt-SDK ab 24.10. Es
verwendet dessen eigene Feed-Konfiguration, installiert die benötigten Feed-
Pakete und ermittelt das Ziel ausschließlich aus dessen Konfiguration. Das
Script ersetzt weder Feed-Pins noch schreibt es eine Board- oder Geräte-ID vor.

## Linux/386-BPF-Socket-Option

Die neue Architekturmatrix deckte auf, dass `syscall.SYS_SETSOCKOPT` auf
`linux/386` nicht verfügbar ist: Diese ABI verwendet `socketcall(2)` mit dem
`setsockopt`-Subcall 14. `attachIPTransportFilterProgram()` ruft deshalb jetzt
`setSockoptPointer()` auf. Für 386 wird `socketcall(2)` mit der fünfteiligen
Argumentstruktur verwendet; die übrigen Linux-Architekturen verwenden den
direkten `setsockopt`-Systemaufruf. Damit lässt sich der AF_PACKET-BPF-Filter
auch für 32-Bit-x86 kompilieren.

## Neue Dateien und Änderungen

- `openwrt/TARGETS.md`: Go-Architektur-/ABI-Mapping und Supportgrenze.
- `openwrt/DEPENDENCIES.md`: generische direkte, transitive und optionale
  OpenWrt-Laufzeitabhängigkeiten.
- `openwrt/build-sdk.sh`: geräteunabhängiger SDK-Build ab 24.10.
- `go/scripts/test-openwrt-target-matrix.sh`: Cross-Build für alle elf
  Architektur-Selektoren aus dem OpenWrt-24.10-Go-Feed.
- `go/scripts/test-openwrt-sdk-script.sh`: SDK-Orchestrierungs-Mock ohne
  Hardware-/Board-Annahme.
- `go/internal/traffic/socketopt_linux_386.go` und
  `socketopt_linux_other.go`: ABI-spezifische `setsockopt`-Implementierung.
- `go/internal/traffic/capture_packet_linux.go`: BPF-Attach nutzt den
  plattformabhängigen Helper.

Der frühere gerätespezifische SDK-Helfer und das zugehörige Beispielprofil
wurden entfernt. Historische Änderungsprotokolle nennen frühere Testgeräte teilweise
weiterhin; sie sind keine aktuelle Paket- oder Supportvoraussetzung.

## Verifikation Go305

- `go build ./...`: **PASS**.
- `go vet ./...`: **PASS**.
- Fokussierte HTTP-Regression (`TestNDPI46HTTP|TestNativeDPIHTTP`): **PASS**.
- `go test ./... -run '^$'`: **PASS** (Kompilierung aller Pakete/Testdateien).
- `make verify-layout`: **PASS**.
- `make verify-openwrt-package` und `make verify-openwrt-dependencies`: **PASS**.
- `make test-openwrt-package-build`: **PASS** (Legacy-`go-cross` und
  versionierter Host-Go-Pfad, generische Target-Auswahl; kein IPK erzeugt).
- `make test-openwrt-sdk-script`: **PASS** (SDK-Mock für 24.10, Snapshot und
  neuere Version; Feed-Nutzung, Paketinstallation, IPK-Erkennung und Cleanup).
  Die gefundenen IPKs sind Test-Fixtures des Mocks, keine realen Release-IPKs.
- `make test-openwrt-target-matrix`: **PASS** (alle elf `GO_ARCH_DEPENDS`-
  Selektoren als CGO-freie Linux-Binaries cross-kompiliert; ARMv5-Baseline,
  x86-64-v1 sowie MIPS/MIPS64 softfloat in der Matrix).
- Zusätzliche ABI-Cross-Builds `GOARM=6`, `GOARM=7` und `GO386=softfloat`: **PASS**.
- Shell-Syntaxprüfung der neuen und aktualisierten Scripts: **PASS**.
- MIPS/MIPS64-Hardfloat wurde im Zeitfenster nicht separat fertig cross-kompiliert;
  die OpenWrt-Feeds wählen diese ABI-Werte weiterhin zielabhängig.

Nicht als erledigt gewertet: vollständiger `go test ./...`-Lauf, echter SDK-
IPK-Build für alle Targetfamilien, Installation auf Geräten und Live-Tests
aller Kernel-/Treiberkombinationen. Die Cross-Build-Matrix ist ein
Kompilierbarkeitsnachweis, keine pauschale Hardwarefreigabe.
