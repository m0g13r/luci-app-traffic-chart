# PARITY-MATRIX-Go246

| Bereich | Ergebnis | Nachweis / Einschränkung |
|---|---|---|
| Go-Runtime-Verhalten | Unverändert | Keine produktive Go-Implementierung geändert; nur Skip-/Fehlerdiagnose des DNS-Live-Tests präzisiert. |
| Vollständige normale Go-Suite | Nicht erneut ausgeführt | Letzter vollständiger Go245-Nachweis: 2.638 PASS, 1 `nft_fib`-SKIP, 0 FAIL. |
| Vollständige Race-Suite | Nicht erneut ausgeführt | Letzter vollständiger Go245-Nachweis: 2.638 PASS, 1 `nft_fib`-SKIP, 0 FAIL. |
| DNS-FIB-/REDIRECT-Kernelpfad | Zielkernelprüfung offen | Host-Kernel hat kein `nft_fib`; vollständige DNS-Regel braucht `kmod-nft-fib` und `kmod-nft-nat`. Strikter Gate bleibt erforderlich. |
| OpenWrt-Rezept statische Prüfung | PASS | `verify-openwrt-package.sh` und in `make verify-layout` integriert. |
| OpenWrt Buildroot-Makefile/Symlink | PASS | Isolierter Buildroot-Mock mit echtem Quell-Symlink. |
| Go-Build im Mock | PASS | CGO-freies statisches Go-Binary erzeugt. |
| Mock-Install-Staging | PASS | Daemon, Init, UCI, sysctl, SQM, rpcd, ACL, LuCI-Views und Menü. |
| Mock-Cross-Build amd64 | PASS | Statisches ELF x86-64. |
| Mock-Cross-Build ARM64 | PASS | Statisches ELF AArch64. |
| Mock-Cross-Build ARMv7 | PASS | Statisches ELF ARM EABI5 mit `GOARCH=arm`, `GOARM=7`. |
| Mock-Cross-Build MIPSLE | PASS | Statisches ELF MIPS32 mit `GOMIPS=softfloat`. |
| Echter OpenWrt-SDK-/IPK-/APK-Build | OFFEN | Kein OpenWrt SDK/Buildroot-Tree im Arbeitscontainer. |
| Projektweite Lizenz | RELEASE-BLOCKER | Keine Lizenzdatei/-deklaration für Go-Backend und LuCI-Assets; `NOASSERTION` ist nur ein ehrlicher Platzhalter. |
| Qualcomm-NSS-Module und Qdisc-ABI | ZIEL-FIRMWARE ERFORDERLICH | `nss_ifb` samt `modules.dep`-Abhängigkeiten sowie `nsstbl`/`nssfq_codel` müssen von der passenden Vendor-Firmware kommen. |
| Qualcomm NSS/PPE-Hardware | OFFEN | Kein echter Zielrouter in dieser Umgebung. |

## Paketaufteilung

- `luci-app-traffic-chart`: Go-Daemon und OpenWrt-/LuCI-Integration mit
  Abhängigkeiten `luci-base`, `rpcd`, `sqm-scripts`, `kmod-nft-core`, `kmod-nf-conntrack` sowie der Go-unterstützten
  Zielarchitektur.
- `luci-app-traffic-chart-dns-redirect`: separates Metapaket mit
  `kmod-nft-fib` und `kmod-nft-nat`; schaltet die UCI-Option nicht automatisch ein.

Die Standardkonfiguration hält `dns_redirect` auf `0`. Ein Skip des
Kernel-FIB-Live-Tests ist kein Nachweis für DNS-Redirect-Funktionalität.
