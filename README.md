# LuCI Traffic Chart

Traffic Chart ist ein Netzwerk-Traffic-Monitor für **OpenWrt und LuCI**. Das Projekt verbindet eine native Go-Backend-Komponente mit der vorhandenen LuCI-Oberfläche und den OpenWrt-/SQM-Integrationsdateien.

Das Backend heißt `trafficchartd`. Es verarbeitet Conntrack-Daten und betreibt den Paket-Capture-Worker; die LuCI-Oberfläche stellt die erfassten Verkehrsdaten, Zuordnungen und Verlaufsansichten dar.

**Aktueller Paketstand:** `1.2.1-r16`  
**Go-Backend-Dokumentation:** [`go/README.md`](go/README.md)

## Funktionen

- **Traffic-Erfassung und -Zuordnung:** Conntrack-basierte Aggregation und ergänzende Paket-Erfassung.
- **LuCI-Ansichten:** Darstellung der erfassten Verkehrsdaten in der bestehenden JavaScript-/LuCI-Oberfläche.
- **DNS- und TLS-Zuordnung:** DNS- und SNI-basierte Zuordnung, einschließlich der zugehörigen Backend-Zustände.
- **Verlauf:** persistierte Traffic-History mit Tages- und Jahresansicht. Die Tages-Retention orientiert sich an lokalen Kalendertagen; zusätzliche Bucket- und Größenlimits begrenzen den Speicherbedarf.
- **NSS/SQM-Integration:** QoS-Klassifizierung über die Go-Implementierung, nftables-Regeln und die von SQM aufgerufene Plugin-Schnittstelle.
- **Optionale DNS-Umleitung:** separate nftables-FIB-/REDIRECT-Unterstützung. Sie ist standardmäßig deaktiviert und benötigt zusätzliche, zum laufenden Kernel passende OpenWrt-Kernelmodule.

Die Funktionsdetails und aktuellen Grenzen sind in den Abschnitten [OpenWrt-Integration](openwrt/README.md), [Abhängigkeiten](openwrt/DEPENDENCIES.md) und [Zielarchitekturen](openwrt/TARGETS.md) dokumentiert.

## Architektur und Verzeichnisstruktur

| Pfad | Inhalt |
|---|---|
| `go/` | Go-Modul, Daemon `trafficchartd`, Backend, Tests und Go-Buildziele |
| `openwrt/` | OpenWrt-Init-/procd-Integration, Konfiguration, LuCI-JavaScript, ACLs, Menüdefinitionen und native Paketdefinition |
| `po/` | Übersetzungsvorlagen und Sprachkataloge für die LuCI-Oberfläche |
| `build/` | erzeugte Sprachpaket-Artefakte |
| `traffic-chart_original/` | Original-/Referenzdateien für Vergleiche und Portierungsarbeiten; nicht der Go-Runtime-Pfad |
| `docs/audit/AUDIT_REPORT.txt` | fortgeschriebener Auditbericht |
| `docs/` | Entwicklungs-, Abnahme-, Audit-, Installations- und Paritätsdokumentation; Übersicht: [`docs/README.md`](docs/README.md) |

Die LuCI-Oberfläche bleibt JavaScript. Der native Go-Daemon übernimmt Backend-Aufgaben. Die Dateien `openwrt/trafficchart` und `openwrt/nss-trafficchart.qos` sind dünne Integrationsadapter für procd beziehungsweise die SQM-Plugin-ABI; sie enthalten keine zweite vollständige Shell-Backend-Implementierung.

## OpenWrt-Voraussetzungen

Das Paket ist für **OpenWrt 24.10 und neuer** ausgelegt. Verwende immer Buildroot, SDK, Packages-Feed, LuCI-Feed, Go-Toolchain und Kernelpakete, die zu derselben OpenWrt-Release-/Firmware-Konfiguration gehören.

Das Hauptpaket deklariert diese direkten Laufzeitabhängigkeiten:

- `luci-base`
- `sqm-scripts`
- `nftables`
- `kmod-nft-core`
- eine vom aktiven OpenWrt-Go-Feed freigegebene Zielarchitektur

`golang/host` ist eine Build-Abhängigkeit und wird nicht auf dem Router benötigt. Weitere Abhängigkeiten werden über die OpenWrt-Feeds transitiv aufgelöst.

### Zielarchitekturen

Die OpenWrt-24.10-Go-Feedfreigabe in [`openwrt/TARGETS.md`](openwrt/TARGETS.md) umfasst die ARCH-Werte:

`aarch64`, `arm`, `i386`, `i686`, `loongarch64`, `mips`, `mips64`, `mips64el`, `mipsel`, `riscv64` und `x86_64`.

Die Paketdefinition übernimmt Architektur- und ABI-Werte aus dem aktiven OpenWrt-Go-Feed. Daraus folgt **keine pauschale Hardware- oder Kernel-Freigabe**: NSS-Offload, Vendor-qdisc, Kernel-ABI und Live-Paketpfade müssen auf dem jeweiligen Target separat geprüft werden.

### Paketformat

- OpenWrt 24.10 und ältere opkg-basierte Releases verwenden **IPK**.
- OpenWrt 25.12 und neuer verwenden **APK**.

IPK- und APK-Pakete dürfen nicht vermischt werden. Insbesondere ist ein IPK-Build kein Installationsersatz für einen OpenWrt-25.12+-Router.

### Optionale DNS-Umleitung

Das Hauptpaket benötigt `kmod-nft-fib` und `kmod-nft-nat` nicht. Diese werden nur vom zusätzlichen Metapaket `luci-app-traffic-chart-dns-redirect` für die optionale DNS-Redirect-Funktion nachgezogen. `dns_redirect` ist standardmäßig ausgeschaltet. Kernelmodule müssen exakt zum installierten Kernel-Build passen.

## Bauen

### Empfohlen: passendes OpenWrt-SDK

Vom Repository-Hauptverzeichnis aus:

```sh
./openwrt/build-sdk.sh /pfad/zum/extrahierten-openwrt-sdk
```

Der SDK-Wrapper liest die Paketformat-Konfiguration des SDKs und baut Hauptpaket sowie optionale Sprach- und DNS-Redirect-Pakete im passenden Format.

### In einen OpenWrt-Buildroot einbinden

Die Paketdefinition liegt unter `openwrt/package/traffic-chart/`. Verlinke dieses Verzeichnis im Buildroot als `package/traffic-chart` und baue das Paket mit der zugehörigen OpenWrt-Konfiguration und den passenden Feeds.

Die genauen Prüfschritte:

```sh
make -C go verify-openwrt-dependencies
make -C go verify-openwrt-package
make -C go verify-layout
```

### Go-Backend lokal bauen und prüfen

```sh
cd go

# Backend bauen
make build

# Go-Tests und LuCI-JavaScript-Regressionen
make test

# Statische Analyse
make vet

# Race-Detector für das Backend
make race
```

`make test` umfasst die Go-Tests, die JavaScript-Regressionen und den Test, dass Build-Aufrufe keine veralteten Binärdateien paketieren. Je nach Host, Tests und benötigten Kernel-/Namespace-Funktionen können zusätzliche Systemvoraussetzungen gelten.

## Installation

Installiere das Paketformat, das zu deinem Router passt, und verwende die zugehörigen Paketdateien aus demselben Build.

**OpenWrt 25.12 und neuer (APK):**

```sh
apk add --allow-untrusted ./luci-app-traffic-chart-*.apk
```

**OpenWrt 24.10 (IPK/opkg):**

```sh
opkg install ./luci-app-traffic-chart_*.ipk
```

Die Wildcards nur in einem Verzeichnis verwenden, das die beabsichtigten Traffic-Chart-Paketdateien dieses Builds enthält. Das optionale DNS-Redirect-Metapaket nur zusätzlich installieren, wenn die DNS-Umleitung gewünscht ist und die passenden Kernelmodule verfügbar sind.

## Tests und Verifikationsgrenzen

Das Repository enthält Go-Unit- und Regressionstests, LuCI-JavaScript-Tests, Paket-/Abhängigkeitsprüfungen, SDK-Orchestrierungs-Mocks und Cross-Compile-Prüfungen. Nützliche Einstiegspunkte sind:

- `make -C go test`
- `make -C go vet`
- `make -C go test-openwrt-package-build`
- `make -C go test-openwrt-target-matrix`
- `make -C go test-openwrt-sdk-script`
- `make -C go test-isolated`

Ein erfolgreicher Mock- oder Cross-Compile-Test ersetzt keinen echten Build mit dem konkreten SDK und keine Live-Prüfung auf dem Zielrouter. Kernel-/nftables-Live-Tests, NSS-Offload und Hardware-Kompatibilität bleiben targetbezogene Release-Prüfungen. Die jeweils bekannten Ergebnisse und offenen Punkte stehen im [Auditbericht](docs/audit/AUDIT_REPORT.txt) und in den zugehörigen Test-/Abnahmedokumenten.

## Version und Änderungsdokumentation

Die Paketversion steht in [`VERSION`](VERSION) und wird in der OpenWrt-Paketdefinition festgelegt. Der Go-Backend-Stand und die jüngsten History-Änderungen sind in [`go/README.md`](go/README.md) beschrieben. Die fortlaufenden Änderungen stehen unter [`docs/changelog/`](docs/changelog/); Abnahmen und Paritätsnachweise sind im [`Dokumentationsindex`](docs/README.md) verzeichnet.

## Lizenz- und Drittanbieterhinweise

Ein allgemeiner Projekt-Lizenztext liegt derzeit nicht als `LICENSE` im Repository-Hauptverzeichnis. Die Paketdefinition führt `PKG_LICENSE:=NOASSERTION`. Bitte daraus keine pauschale Lizenzfreigabe für alle Projektbestandteile ableiten. Vorhandene Drittanbieter- und Designhinweise liegen unter anderem in `go/THIRD_PARTY_NOTICES.md`, `openwrt/JA4S-LICENSE-NOTICE.txt` und `openwrt/NDPI-DESIGN-REFERENCE-NOTICE.txt`.
