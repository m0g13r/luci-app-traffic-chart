# PARITY-MATRIX-Go249

| Bereich | Ergebnis | Nachweis / Einschränkung |
|---|---|---|
| Hauptpaket-Direktabhängigkeiten | Bereinigt | `luci-base`, `sqm-scripts`, `kmod-nft-core` plus Go-Architekturfilter |
| Redundante `rpcd`-Abhängigkeit | Entfernt | `luci-base` zieht rpcd und LuCI-RPC-Module transitiv nach |
| Redundante `kmod-nf-conntrack`-Abhängigkeit | Entfernt | `kmod-nft-core` → `kmod-nf-nat` → `kmod-nf-conntrack` |
| SQM-Adapter | Unverändert | `sqm-scripts` bleibt erforderlich für `/usr/lib/sqm/nss-trafficchart.qos` und dessen Plugin-ABI |
| DNS-Redirect Kernelpakete | Optional | `kmod-nft-fib` und `kmod-nft-nat` bleiben im separaten Metapaket; UCI-Default bleibt aus |
| tcpdump/libpcap | Nicht benötigt | AF_PACKET-Capture im Go-Prozess; Recipe-/Source-Guard gegen Rückkehr externer tcpdump-Aufrufe |
| ip/tc/nft/conntrack CLI | Nicht benötigt vom Daemon | native rtnetlink-, NETLINK_NETFILTER- und ctnetlink-Schnittstellen |
| UCI-/ubus-CLI | Nicht benötigt | Parser bzw. ubus Unix-Socket-Protokoll im Go-Prozess |
| OpenWrt-Paketprüfung | Auszuführen | `make -C go verify-openwrt-package` |
| Go-Paket-Build-Mock | Auszuführen | `make -C go test-openwrt-package-build` |
| R7800-SDK-Orchestrator-Mock | Auszuführen | `make -C go test-r7800-sdk-script` |
| Go vet / Build | Auszuführen | `go vet ./...`, `go build ./...` |
| Vollständige isolierte Testsuite Go249 | Nicht erneut ausgeführt | Keine neue PASS-Behauptung; Go249 ändert Paketmetadaten/Dokumentation, keinen Go-Anwendungscode |
| Echter OpenWrt 24.10.6 SDK/IPK-Build | Offen | SDK-Download und reales SDK weiterhin nicht in dieser Arbeitsumgebung |
| Qualcomm NSS/PPE-Hardware | Offen | Erfordert den tatsächlichen R7800 und dessen Firmware-NSS-Stack |
| Projektweite Lizenz | Release-Blocker | `PKG_LICENSE:=NOASSERTION` bleibt bestehen, bis Rechteinhaber Lizenz festlegt |
