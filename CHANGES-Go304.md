# Go304 – OpenWrt-Laufzeitabhängigkeiten geprüft und Dokumentation abgeglichen

Go304 prüfte die OpenWrt-IPK-/Kernel-Paketabhängigkeiten anhand eines
konkreten OpenWrt-24.10.6-Feedstands. Diese historische Einzel-Feedprüfung war
keine Einschränkung oder Definition der unterstützten OpenWrt-Zielplattformen;
Go305 stellt die Paket- und Architekturprüfung auf OpenWrt 24.10+ um.

## Direkte Abhängigkeiten des Haupt-IPK

`luci-app-traffic-chart` deklariert weiterhin nur:

- `luci-base`
- `sqm-scripts`
- `kmod-nft-core`
- den von OpenWrt ausgewerteten Architekturfilter (`GO_ARCH_DEPENDS`)

`rpcd` wird durch das gepinnte `luci-base`-Rezept über `LUCI_DEPENDS`
nachgezogen. `kmod-nf-conntrack` wird über `kmod-nft-core` → `kmod-nf-nat`
installiert. Beide werden nicht doppelt als direkte Abhängigkeit deklariert.

`sqm-scripts` zieht entsprechend dem OpenWrt-24.10-Feed `tc`,
`kmod-sched-cake`, `kmod-ifb`, `iptables` und `iptables-mod-ipopt` nach. Diese
Pakete sind transitive Bestandteile des vollständigen SQM-Frameworks, das den
mitgelieferten `nss-trafficchart.qos`-Adapter lädt.

## Optionale Kernelpakete

`kmod-nft-fib` und `kmod-nft-nat` bleiben ausschließlich Abhängigkeiten des
optionalen `luci-app-traffic-chart-dns-redirect`-Metapakets. Dessen Installation
aktiviert `dns_redirect` nicht. `kmod-nft-fib` und `kmod-nft-nat` werden in
einem Standard-OpenWrt-Image in der Regel bereits durch `firewall4` nachgezogen;
das Haupt-IPK verlässt sich darauf aber nicht, damit minimierte Images die
Funktion nicht unbeabsichtigt aktivieren oder zusätzliche Kernelmodule
installieren.

`golang/host` bleibt separat in `PKG_BUILD_DEPENDS`. Es ist ein Werkzeug für
den Build-Host und keine Laufzeit-Abhängigkeit, die auf dem Router installiert
wird.

## Dokumentation und Prüfungen

- Korrigiert wurden alte Paketierungsangaben, die `rpcd` und
  `kmod-nf-conntrack` als direkte Hauptpaket-Abhängigkeiten aufführten.
- `openwrt/DEPENDENCIES.md` dokumentiert die direkte und transitive Kette.
  Die 24.10.6-Feedquellen dienen dabei als Referenz für die Paketmetadaten,
  nicht als geräte- oder SDK-spezifische Voraussetzung.
- `go/scripts/verify-openwrt-dependencies.sh` prüft die direkte
  `DEPENDS`-Zeile, die Trennung von Build- und Laufzeit-Abhängigkeiten, das
  optionale DNS-Metapaket, die Feed-Deklarationen und die Konsistenz der Paketdokumente.
- `verify-openwrt-package.sh` ruft den neuen Abhängigkeits-Gate mit auf;
  `make verify-openwrt-dependencies` kann ihn separat starten.

## Gepinnte Referenzen

- OpenWrt Packages `sqm-scripts`, Commit
  `ef7746c5e9ffc9ba128c4cf76e9e22fb52872f7a`.
- LuCI `luci-base`, Commit
  `aa4865e8e6472d6ba68e541688065fc2235bbd83`.
- OpenWrt Kernelpakete, Release `v24.10.6` (`netfilter.mk`).
- OpenWrt `firewall4`, Release `v24.10.6` (bestätigt die optionalen
  `kmod-nft-fib`- und `kmod-nft-nat`-Abhängigkeiten).

## Verifikation

- `go/scripts/verify-openwrt-dependencies.sh`: **PASS**.
- `make verify-openwrt-dependencies`: **PASS**.
- `make verify-openwrt-package` und `make verify-layout`: **PASS**.
- Der damalige gerätespezifische SDK-Mock wird in Go305 durch
  `make test-openwrt-sdk-script` für beliebige passende SDKs ersetzt.
- `make test-openwrt-package-build`: Legacy- und versionierter Toolchain-Pfad
  erzeugten ihre Test-Binaries; der anschließende vollständige ARM-
  Makro-Build überschritt das 300-Sekunden-Zeitfenster und ist nicht als PASS
  gewertet.
- Ein vollständiger SDK-IPK-Build auf einem passenden OpenWrt-SDK und die
  Installation auf echter Hardware sind damit noch nicht belegt.
