# Paritätsmatrix Go304 – OpenWrt-Paketabhängigkeiten

Go304 behandelt keine neue DPI-Protokollregel. Der Schritt prüfte die direkten
und transitiven OpenWrt-Abhängigkeiten anhand eines einzelnen OpenWrt-24.10.6-Feedstands.
Dieser historische Feedstand definiert nicht die unterstützten Zielplattformen;
Go305 führt die generische Feed-/Architekturprüfung für OpenWrt 24.10+ ein.

| Ebene | Paket / Funktion | Go304-Bewertung |
|---|---|---|
| Direkte Runtime-Abhängigkeit | `luci-base` | erforderlich: LuCI-, Ucode- und RPC-Laufzeit |
| Direkte Runtime-Abhängigkeit | `sqm-scripts` | erforderlich, solange der SQM-ABI-Adapter `/usr/lib/sqm/nss-trafficchart.qos` mitgeliefert wird |
| Direkte Runtime-Abhängigkeit | `kmod-nft-core` | erforderlich für die nativen `NETLINK_NETFILTER`-Tabellen-/Set-/Rule-Pfade |
| Transitiv über `luci-base` | `rpcd`, `rpcd-mod-file`, `rpcd-mod-luci`, `rpcd-mod-ucode` und Ucode-Module | durch die gepinnte `LUCI_DEPENDS`-Metadatenkette abgedeckt; nicht direkt wiederholen |
| Transitiv über `sqm-scripts` | `tc`, `kmod-sched-cake`, `kmod-ifb`, `iptables`, `iptables-mod-ipopt` | vom vollständigen Upstream-SQM-Paket mitgebracht |
| Transitiv über `kmod-nft-core` | `kmod-nfnetlink`, `kmod-nf-reject`, `kmod-nf-nat`, `kmod-nf-log`, `kmod-lib-crc32c` und IPv6-Bedingungen | von der Kernel-Paketdefinition aufgelöst |
| Transitiv über `kmod-nf-nat` | `kmod-nf-conntrack` | bereits abgedeckt; keine direkte Zusatzabhängigkeit |
| Optionales DNS-Redirect | `kmod-nft-fib`, `kmod-nft-nat` | nur vom DNS-Redirect-Metapaket angefordert; UCI-Option bleibt standardmäßig deaktiviert |
| Build-Host | `golang/host` | `PKG_BUILD_DEPENDS`, nicht auf dem Router erforderlich |
| Historischer ARM-Build-Check | `GOOS=linux`, `GOARCH=arm` | war nur ein einzelner Testfall und ist durch die generische 11-Architektur-Matrix in Go305 ersetzt |

## Quellenstände

- OpenWrt Packages: `ef7746c5e9ffc9ba128c4cf76e9e22fb52872f7a`
  (`net/sqm-scripts/Makefile`).
- LuCI: `aa4865e8e6472d6ba68e541688065fc2235bbd83`
  (`modules/luci-base/Makefile`).
- OpenWrt Kernelmetadaten: `v24.10.6`
  (`package/kernel/linux/modules/netfilter.mk`).
- OpenWrt `firewall4`: `v24.10.6` (`package/network/config/firewall4/Makefile`).
- OpenWrt Firewall: `v24.10.6`
  (`package/network/config/firewall4/Makefile`).

## Verifikation Go304

- Direkte IPK-`DEPENDS`-Zeile und Ausschluss transitiver/optionaler Pakete:
  **PASS**.
- Trennung von `PKG_BUILD_DEPENDS:=golang/host` und Router-Runtime:
  **PASS**.
- Feed-Pin-, Dokumentations- und optionaler DNS-Metapaket-Gate:
  **PASS**.
- `make verify-openwrt-package` und `make verify-layout`: **PASS**.
- Der damalige gerätespezifische SDK-Mock wird in Go305 durch
  `make test-openwrt-sdk-script` für generische SDKs ersetzt.
- `make test-openwrt-package-build`: Legacy- und versionierter Pfad erzeugten
  ihre Binaries; der ARM-Makro-Build überschritt das Zeitfenster und
  bleibt unbestätigt.
- Ein echter SDK-IPK-Build ist kein lokaler Stubtest und wurde nicht ausgeführt.

## Grenzen

Die aufgelistete Abhängigkeitskette belegt die Paketmetadaten der gepinnten
OpenWrt-Quellen. Sie beweist weder, dass ein bestimmter Router alle optionalen
Module installiert hat, noch die Kompatibilität proprietärer Qualcomm-NSS-
Module und Qdiscs. Dafür sind die zum installierten Kernel passenden IPKs und
Live-Tests auf den jeweiligen Zielgeräten erforderlich.
