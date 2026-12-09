# CHANGES-Go246 – natives OpenWrt-Paketrezept

## Änderungen

- Ergänzt `openwrt/package/traffic-chart/Makefile` als natives OpenWrt-
  Buildroot-Rezept für `luci-app-traffic-chart` und das optionale
  Metapaket `luci-app-traffic-chart-dns-redirect`.
- Das Basispaket hängt von der Go-unterstützten Zielarchitektur sowie
  `luci-base`, `rpcd`, `sqm-scripts`, `kmod-nft-core` und
  `kmod-nf-conntrack` ab. `kmod-nft-fib` und `kmod-nft-nat` sind ausdrücklich
  keine Pflichtabhängigkeiten des Daemons.
- Das separate DNS-Redirect-Metapaket zieht `kmod-nft-fib` und `kmod-nft-nat`
  für genau den installierten OpenWrt-Kernel nach. Es aktiviert `dns_redirect` nicht;
  `/etc/config/trafficchart` behält den sicheren Standardwert `0`.
- Der Build verwendet `golang/host` und die Architektur-/CPU-Variablen aus
  `feeds/packages/lang/golang/golang-values.mk`. Er ist statisch und CGO-frei,
  verwendet `GOTOOLCHAIN=local`, `GOPROXY=off` und `GOSUMDB=off` und lädt keine
  Go-Module aus dem Netz.
- Die lokale Go-Quelle wird über `USE_SOURCE_DIR` bereitgestellt und in
  `Build/Prepare` in ein separates `PKG_BUILD_DIR` kopiert. Das Build schreibt
  dadurch keine Binärdatei in den Repository-Quellbaum.
- Der Paketpfad wird vor den OpenWrt-Includes festgehalten und anschließend
  mit `realpath` aufgelöst. Dies funktioniert sowohl bei direktem Aufruf als
  auch über den empfohlenen OpenWrt-Paket-Symlink.
- `go/scripts/verify-openwrt-package.sh` prüft Paketabhängigkeiten,
  Architekturfilter, optionale FIB-/NAT-Abhängigkeiten, sichere DNS-Defaults
  und Install-Payload. `make verify-layout` führt diese Prüfung jetzt mit aus.
- Das Paketrezept dokumentiert ausdrücklich, dass die Qualcomm-spezifischen
  `nss_ifb`-/Qdisc-Kernelkomponenten aus der Ziel-Firmware kommen müssen und
  nicht durch das generische LuCI-IPK bereitgestellt werden.
- Der DNS-Live-Test meldet fehlende `nft_fib`- und/oder `nft_redir`-Expressions
  korrekt; sein erfolgreicher Lauf legt die vollständige Produktionsregel an.
- Dokumentiert ist die Paketinstallation in
  `openwrt/package/traffic-chart/README.md`.

## Verifikation in dieser Umgebung

- `go/scripts/verify-openwrt-package.sh`: PASS.
- `make -C go verify-layout`: PASS.
- OpenWrt-Buildroot-Mock: Makefile-Auswertung, lokales Quellkopieren,
  echter Go-Build und Install-Staging: PASS.
- Der Mock-Build wurde über einen Symlink-Pfad ausgeführt, wie er in einem
  OpenWrt-Buildroot verwendet wird: PASS.
- Statische Ziel-Binaries im Mock für amd64, ARM64, ARMv7 und MIPSLE/softfloat
  wurden erzeugt; `file` bestätigte die ELF-Architekturen.

Ein echtes OpenWrt-SDK/Buildroot liegt hier nicht vor. Deshalb wurden keine
IPK/APK-Dateien erzeugt und kein echter OpenWrt-Paket-Build behauptet. Der
Go-Anwendungscode wurde in Go246 nicht verändert; die vollständigen normale
und Race-Suite-Ergebnisse aus Go245 (je 2.638 PASS, 1 transparenter
`nft_fib`-Skip, 0 FAIL) sind damit der letzte vollständige Go-Testnachweis,
aber in Go246 nicht erneut ausgeführt.

## Offene Release-Punkte

- Der Host-Kernel stellt `nft_fib` weiterhin nicht bereit. Der optionale
  DNS-Redirect-Live-Test muss auf dem vorgesehenen Zielkernel mit passendem
  `kmod-nft-fib` und `kmod-nft-nat` den strikten Gate
  `make test-isolated-require-nft-fib` bestehen.
- Es gibt keine projektweite Lizenzdeklaration und keine Lizenzdatei für
  Go-Backend und LuCI-Assets. Das Rezept verwendet deshalb vorläufig
  `PKG_LICENSE:=NOASSERTION`; Rechteinhaber müssen die Lizenz vor
  Veröffentlichung festlegen.
- Das Zielgerät muss passende Vendor-Module `nss_ifb` samt Abhängigkeiten und
  die `nsstbl`-/`nssfq_codel`-Qdiscs aus seiner Firmware bereitstellen. Ein
  echter OpenWrt-SDK/IPK-Build und die Qualcomm-NSS/PPE-Hardwareabnahme bleiben
  offen.
