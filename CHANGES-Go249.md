# Go249 – redundante OpenWrt-Laufzeitabhängigkeiten entfernt

Go249 bereinigt die direkten OpenWrt-Paketabhängigkeiten des R7800-IPK, ohne
Funktionalität aus dem Paket zu entfernen.

## Änderungen

- `+rpcd` wurde aus `DEPENDS` entfernt: `luci-base` zieht `rpcd` und die
  LuCI-RPC-Module bereits transitiv nach.
- `+kmod-nf-conntrack` wurde aus `DEPENDS` entfernt: OpenWrt 24.10 definiert
  `kmod-nft-core` mit einer Abhängigkeit auf `kmod-nf-nat`; `kmod-nf-nat`
  zieht `kmod-nf-conntrack` nach.
- `+luci-base`, `+sqm-scripts` und `+kmod-nft-core` bleiben direkte
  Abhängigkeiten. `sqm-scripts` bleibt erforderlich, weil das Paket den
  `nss-trafficchart.qos`-Adapter unter `/usr/lib/sqm` installiert und das
  Upstream-SQM-Framework dessen Plugin-ABI bereitstellt.
- Die optionale DNS-Redirect-Metapaket-Aufteilung bleibt unverändert.
  `kmod-nft-fib` und `kmod-nft-nat` werden nicht zur Basispaketpflicht.
- Neue R7800-Abhängigkeitsdokumentation unterscheidet direkte/transitive
  Pakete, BusyBox-/Basis-Applets und optionale Integrationen.
- Paketverifikationen prüfen jetzt die minimale direkte DEPENDS-Zeile und
  verhindern, dass `tcpdump` oder `libpcap` versehentlich als Paketabhängigkeit
  oder externer Packet-Capture-Aufruf zurückkehren.

## Laufzeit-Audit

Der Go-Backend verwendet `AF_PACKET` für Paketmitschnitt, rtnetlink für
Routen-/Qdisc-Zugriffe, `NETLINK_NETFILTER` für NFTables und ctnetlink für
Conntrack. Er startet dafür keine `tcpdump`-, `ip`-, `tc`-, `nft`- oder
`conntrack`-Kommandozeilenprogramme. `uci` und `ubus` werden ebenfalls nicht
als CLI-Werkzeuge aufgerufen.

Der Domain-Updater verwendet weiterhin Systemwerkzeuge aus dem OpenWrt-Basis
(BusyBox-`sha256sum`, `awk`, `cp`, `wc`, `sleep`, `logger` sowie
`jsonfilter` und `uclient-fetch`). Reverse DNS verwendet `nslookup` oder
optionale Resolver-Alternativen. `netifyd` und `iw` sind optionale Integrationen.

## Verifikation

- `make -C go verify-openwrt-package` – Paket-Metadaten, Toolchain-Pfade,
  R7800-GOARM=7, direkte Abhängigkeiten und optionale DNS-Kernelmodule.
- `make -C go test-openwrt-package-build` – tatsächliche OpenWrt-
  `Build/Prepare`-/`Build/Compile`-Makros gegen den lokalen Buildroot-Mock.
- `make -C go test-r7800-sdk-script` – SDK-Feed-Pinning, IPK-Erkennung und
  `feeds.conf`-Restore im SDK-Mock.
- `go vet ./...` und `go build ./...`.

Ein echter 24.10.6-SDK-/IPK-Build und die Qualcomm-NSS/PPE-Hardwareabnahme
bleiben offen. Die vollständige Go-Gesamttestsuite wurde in Go249 nicht erneut
ausgeführt; die letzte vollständige normale und Race-Suite-Bestätigung stammt
aus Go245.
