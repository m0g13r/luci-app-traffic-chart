# OpenWrt-Laufzeit- und Build-Abhängigkeiten (OpenWrt 24.10+)

Diese Matrix beschreibt das plattformneutrale Traffic-Chart-Paket (IPK auf opkg-basierten Releases, APK auf OpenWrt 25.12+). Es gibt keine
Bindung an ein bestimmtes Board, SoC, Gerät, Kernel-ABI oder einen einzelnen
SDK-Build. Das Paket wird mit dem SDK und den Feeds gebaut, die zur jeweiligen
OpenWrt-Firmware gehören. Die konkreten transitiven Abhängigkeiten und
Kernel-ABI-Versionen werden vom Paketmanager des jeweiligen Builds aufgelöst.

## Direkte Abhängigkeiten des Hauptpakets

Die Paketdefinition `openwrt/package/traffic-chart/Makefile` deklariert:

| Abhängigkeit | Grund | Einordnung |
|---|---|---|
| `$(GO_ARCH_DEPENDS)` | Beschränkt Installation auf Linux-Architekturen, die der OpenWrt-Go-Feed freigibt | Architekturvoraussetzung |
| `luci-base` | LuCI-Laufzeit, Ucode- und RPC-Integration | direkt |
| `sqm-scripts` | SQM-Init, Framework-Funktionen und Plugin-ABI unter `/usr/lib/sqm` | direkt |
| `nftables` | nft(8)-Userspace-Compiler und Batch-Installation der Go-generierten QoS-Regeln | direkt |
| `kmod-nft-core` | nftables-Kernfunktionen für die installierten Regeln | direkt |

`nftables` stellt das `nft`-Programm für die atomare Installation der von Go
erzeugten QoS-Regeln bereit. `tc` wird von `sqm-scripts` transitiv installiert
und führt die NSS-Vendor-qdisc-Befehle aus. `golang/host` ist ausschließlich
`PKG_BUILD_DEPENDS` und wird beim Paketbau auf dem Buildhost verwendet; es ist
keine Router-Laufzeitabhängigkeit.

## Transitive Abhängigkeiten (Referenz: OpenWrt 24.10 Feed)

Die Paketrezepte der Feeds lösen die folgenden Ketten auf. Die Aufzählung ist
eine Erklärung des 24.10-Referenzstands; bei späteren Feedständen ist die
Abhängigkeitsmetadaten-Datei des erzeugten IPK/APK bzw. die Feed-Paketdefinition
autoritativ.

- `luci-base` zieht `rpcd`, `rpcd-mod-file`, `rpcd-mod-luci`,
  `rpcd-mod-ucode`, `cgi-io`, Ucode-Module und `liblucihttp-ucode` nach.
- `sqm-scripts` zieht `tc`, `kmod-sched-cake`, `kmod-ifb`, `iptables` und
  `iptables-mod-ipopt` nach.
- `kmod-nft-core` zieht unter anderem `kmod-nfnetlink`, `kmod-nf-reject`,
  `kmod-nf-nat`, `kmod-nf-log` und `kmod-lib-crc32c` nach.
- `kmod-nf-nat` zieht `kmod-nf-conntrack` nach. IPv6-spezifische
  Kernelmodule werden entsprechend der Kernel- und IPv6-Konfiguration ergänzt.

Diese transitiven Pakete werden nicht nochmals als direkte Abhängigkeiten des
Traffic-Chart-IPK deklariert. Dadurch bleibt die Auflösung in der Hand des
jeweils verwendeten OpenWrt-Feeds.

## Optionale DNS-Redirect-Kernelmodule

Nur das zusätzliche leere Metapaket
`luci-app-traffic-chart-dns-redirect` zieht `kmod-nft-fib` und `kmod-nft-nat`
für die optionale nftables-FIB-/REDIRECT-Funktion nach. Das Hauptpaket benötigt
diese Kernelmodule nicht. `dns_redirect` bleibt standardmäßig deaktiviert.

Kernelmodule müssen exakt zum installierten Kernel-Build des jeweiligen
Targets passen. Ein Paket aus einem anderen Target oder Kernel-ABI ist kein
Ersatz. Der Paketmanager löst die zum SDK-/Firmware-Build gehörende
Kernelversion über die OpenWrt-Kernelpaket-Metadaten auf.

## Upstream-Referenzen

- OpenWrt 24.10 Packages Feed, `lang/golang/golang-values.mk`:
  https://github.com/openwrt/packages/blob/openwrt-24.10/lang/golang/golang-values.mk
- OpenWrt 24.10 Packages Feed, `net/sqm-scripts/Makefile`:
  https://github.com/openwrt/packages/blob/openwrt-24.10/net/sqm-scripts/Makefile
- OpenWrt 24.10 LuCI Feed, `modules/luci-base/Makefile`:
  https://github.com/openwrt/luci/blob/openwrt-24.10/modules/luci-base/Makefile
- OpenWrt 24.10 Kernelmodule-Metadaten:
  https://github.com/openwrt/openwrt/tree/openwrt-24.10/package/kernel/linux/modules

Die direkten Paketabhängigkeiten und die getrennte Build-Abhängigkeit werden
mit `make -C go verify-openwrt-dependencies` geprüft. Die Architekturliste
wird mit `make -C go verify-openwrt-package` geprüft; die tatsächlichen
CGO-freien Linux-Cross-Builds laufen mit `make -C go test-openwrt-target-matrix`.

## Go-Modul-Sicherheitskorrekturen (OpenWrt 24.10)

Die direkte Go-Abhängigkeit bleibt auf `libinjection-go v0.2.2` gepinnt, damit
das Mindestziel OpenWrt 24.10 mit seiner Go-1.23-Hosttoolchain erhalten bleibt.
Während `Build/Prepare` wird der Moduldownload mit aktivierter
Go-Checksum-Database geprüft (`go.sum` plus `sum.golang.org`), anschließend
validiert `go mod verify` den Modulcache. Die Quelle wird nur in der isolierten
Paket-Build-Kopie mit den Upstream-Korrekturen PR #74 und PR #133 gepatcht.
Der modulweite Cache und die Originalquelle bleiben unverändert. Der lokale
HTML5-/XSS-Pfad enthält zusätzlich die URL-Scheme-Behandlung für TAB/CR/LF
sowie `&Tab;` und `&NewLine;`. Versionsbasierte Scanner sehen weiterhin die
Modulkennung v0.2.2; der Backport ist kein vollständiges Upstream-Upgrade.
