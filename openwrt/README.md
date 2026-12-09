## OpenWrt-Buildroot-Paket

Eine native Paketdefinition liegt unter `package/traffic-chart/`. Den Ordner
`openwrt/package/traffic-chart` in einen OpenWrt-Buildroot als
`package/traffic-chart` verlinken; die Befehle und Abhängigkeiten stehen in
`package/traffic-chart/README.md`. Das Basispaket benötigt direkt `luci-base`,
`sqm-scripts`, `nftables` und `kmod-nft-core` sowie eine von Go unterstützte
Zielarchitektur. `rpcd` kommt über `luci-base`, `kmod-nf-conntrack` transitiv
über `kmod-nft-core` → `kmod-nf-nat`; `golang/host` ist ausschließlich eine
Build-Abhängigkeit. Die allgemeine Laufzeit-Abhängigkeitsliste steht in
`openwrt/DEPENDENCIES.md`; die Go-Architekturfreigabe aus dem OpenWrt-Feed ist
in `openwrt/TARGETS.md` beschrieben.
`kmod-nft-fib` und `kmod-nft-nat` sind nur
Bestandteil des optionalen DNS-Redirect-Metapakets; die Installation aktiviert
`dns_redirect` nicht. `make -C go verify-openwrt-dependencies` prüft die Paketabhängigkeiten;
`make -C go verify-layout` prüft zusätzlich die Deployment-Struktur.

# OpenWrt-Laufzeitintegration

Dieses Verzeichnis enthält die OpenWrt-/LuCI-Integrationsdateien für den
Go-Backend-Port.

- `trafficchart`: notwendiger `rc.common`-/procd-Adapter. Er registriert den
  gemeinsamen Backend-Prozess für Conntrack-Aggregation und den darin
  eingebetteten Capture-Worker. RDNS und optionale Domain-Updates bleiben eigene
  überwachte Worker. DNS, Conntrack, Persistenz, Netzwerkabfragen und
  Service-Planung liegen in `trafficchartd`.
- `nss-trafficchart.qos`: notwendiger sqm-scripts-ABI-Adapter. SQM erwartet ein
  Shell-Plugin mit `sqm_start()`/`sqm_stop()`, aber die Datei enthält keine
  Shaper-, WAN-, Modul-, nftables- oder qdisc-Implementierung mehr. Sie reicht
  die von SQM gelieferten Parameter an `trafficchartd sqm-nss-start` und
  `trafficchartd sqm-nss-stop` weiter.
- Die NSS/SQM-Lifecycle-Logik liegt in
  `go/internal/traffic/nss_qos_lifecycle_linux.go`. Modul- und IFB-Verwaltung
  sowie Link-State laufen über Go und rtnetlink. Go erzeugt die nftables-Policy
  und übergibt sie als atomaren Batch an `nft -f -`; `tc qdisc add` installiert
  `nsstbl` und `nssfq_codel`. So werden für die Kernel-ABI-kritischen
  Expression- und Vendor-qdisc-Strukturen dieselben OpenWrt-Werkzeuge wie im
  Originalskript verwendet.
- Der SQM-Adapter bleibt ein dünner Shell-Einstiegspunkt. Im Produktivpfad
  startet `trafficchartd` gezielt `nft` und `tc`; die Go-Implementierung steuert
  weiterhin Konfiguration, Policy-Generierung, Queue-Parameter und Lifecycle.
- `trafficchart.config` und `trafficchart.sysctl` enthalten OpenWrt-Konfiguration.
- `traffic_chart.js`, `trafficchart_config.js` sowie ACL-/Menü-JSON sind das
  vorhandene LuCI-Frontend und bleiben JavaScript/JSON; sie sind kein Go-
  Backend.

## Paketformat und SDK-Version

OpenWrt 24.10 und aeltere opkg-basierte Releases verwenden IPK-Pakete.
OpenWrt 25.12 und neuer verwenden APK; der SDK-Wrapper
`openwrt/build-sdk.sh` erkennt `CONFIG_USE_APK` aus der SDK-Konfiguration und
baut Hauptpaket, DNS-Redirect-Metapaket und Sprachpakete im passenden Format.
Ein manueller Build mit `build-all.sh` erzeugt standardmaessig IPK und APK,
sofern apk-tools 3 auf dem Buildhost vorhanden ist. Ohne apk-tools warnt das
Skript und faellt fuer diesen manuellen Build auf IPK zurueck; dieses IPK darf
nicht auf einem 25.12+-Router als APK-Paket installiert werden.

Fuer einen 25.12+-SDK-Build:

```sh
./openwrt/build-sdk.sh /pfad/zum/openwrt-sdk-25.12
```

Fuer einen manuellen Build muss apk-tools 3 verfuegbar sein, zum Beispiel:

```sh
APK=/pfad/zu/apk FORMATS=apk BUILD_I18N=0 \
  ./build-all.sh arm_cortex-a9_vfpv3-d16
```

Installation auf dem Router:

```sh
# OpenWrt 25.12+ (APK; beide zusammengehoerigen Pakete verwenden)
apk add --allow-untrusted ./luci-app-traffic-chart-[0-9]*.apk ./luci-app-traffic-chart-dns-redirect-*.apk

# OpenWrt 24.10 (IPK/opkg; stattdessen die beiden .ipk-Dateien verwenden)
opkg install ./luci-app-traffic-chart_*.ipk ./luci-app-traffic-chart-dns-redirect_*.ipk
```

Die Paketfamilien nicht mischen. Die Wildcards nur in einem Verzeichnis
verwenden, das genau die zwei beabsichtigten Traffic-Chart-Dateien des
passenden Formats enthaelt.

## Grenzen der Verifikation

Für Go311 bestehen `go build ./...`, `go vet ./...`, die Kompilierung aller
Pakete/Testdateien sowie die gezielte DNS/TCP-SYN-Retransmission-Regression.
Die OpenWrt-Paket- und Dependency-Verifier sowie der generische
SDK-Orchestrierungs-Mock bestehen. Ein echter SDK/APK-Build gegen das
25.12.5-SDK und Hardwaretests auf allen Boards bleiben Release-Prüfungen.

Native nftables-Kernel- und Paketpfadtests können in einem isolierten Linux-
Netzwerk-Namespace ausgeführt werden. Der DNS-Redirect-Live-Test legt die
Regel mit `fib`- und `redir`-Expressions an und benötigt dafür die zum
installierten Kernel passenden `kmod-nft-fib`- und `kmod-nft-nat`-Pakete.

Es wird keine pauschale Hardwarefreigabe behauptet. Insbesondere sind die
Kernel-/Treiber-ABI, NSS-Offload-Pfade und Live-Tests auf den jeweiligen
OpenWrt-Targets separat zu validieren.
## Optionale DNS-Umleitung (FIB und REDIRECT)

`dns_redirect` steht in `trafficchart.config` standardmäßig auf `0`. Wenn die
DNS-Umleitung aktiviert werden soll, muss der laufende Router-Kernel die
nftables-FIB- und REDIRECT-Expressions bereitstellen. Auf OpenWrt sind dafür
die zum exakt installierten Kernel-Build passenden Pakete `kmod-nft-fib` und
`kmod-nft-nat` erforderlich. Ein Modul aus einem anderen Kernel-/Firmware-Build
ist kein gültiger Ersatz.

Nach Installation der passenden Kernelmodule SQM neu starten und auf dem
Router `make test-isolated-require-nft-fib` (bzw. den entsprechenden gezielten
Live-Test aus dem Release-CI) ausführen. Dieser Release-Gate schlägt bei
fehlendem `nft_fib` absichtlich fehl, statt den DNS-FIB-Test als Skip zu
verbuchen. `make test-isolated` bleibt dagegen für Kernel ohne diese optionale
Funktion verwendbar und zeigt den Feature-Skip transparent an.
