# PARITY-MATRIX-Go248 – NETGEAR R7800 / OpenWrt 24.10.6

| Bereich | Ergebnis | Nachweis / Einschränkung |
|---|---|---|
| Geräteprofil | Verifiziert | `netgear_r7800`, Target `ipq806x/generic`, SoC `qcom-ipq8065` |
| CPU/ABI | Verifiziert | Cortex-A15, NEON/VFPv4, `arm_cortex-a15_neon-vfpv4` |
| Go-Architektur | Implementiert | `GOOS=linux`, `GOARCH=arm`, target-spezifisch `GOARM=7` |
| GOARM-Fallback | Behoben | leeres `CONFIG_CPU_TYPE` fällt im Go-Feed auf 5; nur ipq806x/generic wird auf 7 angehoben |
| Andere ARM-Targets | Geschützt | Verifikation, dass deren bereits gesetztes GOARM nicht verändert wird |
| Host-Go-Pfad 24.10 | Implementiert | `STAGING_DIR_HOSTPKG/lib/go-cross/bin/go` |
| Versionierter Host-Go-Pfad | Implementiert | `STAGING_DIR_HOSTPKG/lib/go-$(GO_HOST_VERSION)/bin/go` |
| OpenWrt Package Makros | Prüflauf erweitert | `Build/Prepare` und `Build/Compile` mit beiden Hostpfaden plus R7800-ARMv7-Profil |
| ARM ELF Architektur | PASS im Mock | Compilerwrapper protokolliert tatsächlich `GOARCH=arm`, `GOARM=7`; ELF-Header bestätigt `Machine: ARM` (Go-ELF hat hier keine verlässliche `.ARM.attributes`-Sektion) |
| Offizielles SDK | Verifiziert | OpenWrt 24.10.6 ipq806x/generic SDK, 205049.6 KB, SHA-256 in `openwrt/r7800/README.md` |
| Feed-Stände | Gepinnt | packages `ef7746c5...` aus Release-`feeds.buildinfo`; LuCI `aa4865e8...` exakt nach Benutzerangabe |
| R7800-Kernelmodule | Verfügbar | offizielle kmods für ABI `6.6.127-1-8afb4ce0d41d73af16c84fc453419e14` enthalten nft-fib/nat/core und nf-conntrack |
| SDK-Skript-Mock | PASS | Feed-Pinning, Paket-Installaufrufe, IPK-Erkennung, Cleanup und `feeds.conf`-Restore simuliert |
| Echter SDK-/IPK-Build | OFFEN | SDK-Download aus dieser Laufumgebung nicht möglich; `build-sdk.sh` liegt bereit |
| `go vet` / nativer Build | PASS | Go248 Arbeitsbaum |
| Vollständige normale Suite | NICHT NEU BESTÄTIGT | letzter vollständiger Lauf Go245: 2.638 PASS, 1 Kernel-SKIP, 0 FAIL |
| Vollständige Race-Suite | NICHT NEU BESTÄTIGT | letzter vollständiger Lauf Go245: 2.638 PASS, 1 Kernel-SKIP, 0 FAIL |
| DNS-FIB-/REDIRECT | Pakete im Ziel-Feed vorhanden | `kmod-nft-fib` und `kmod-nft-nat` sind im offiziellen R7800-24.10.6-kmod-Feed gelistet; Live-Abnahme auf dem Router noch offen |
| NSS/PPE-Hardware | OFFEN | echter R7800 mit Firmware- und Modulstack nötig |
| Projektlizenz | RELEASE-BLOCKER | bleibt `NOASSERTION`, bis Rechteinhaber Lizenz festlegt |

## Paketaufteilung

- `luci-app-traffic-chart`: Go-Daemon und normale LuCI/rpcd/SQM/NFT-Core-
  Integration.
- `luci-app-traffic-chart-dns-redirect`: optionales Metapaket für
  `kmod-nft-fib` und `kmod-nft-nat`. DNS-Redirect bleibt standardmäßig aus.
