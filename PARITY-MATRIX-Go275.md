# Paritätsmatrix Go275 – Netifyd/nDPI-Portierung

Go275 portiert zusätzliche Netifyd-/nDPI-Adaptersemantik und integriert sie bis zur Flow-Ausgabe. Vollständige nDPI- oder Netifyd-Parität ist ausdrücklich **nicht** erreicht.

## Funktionsmatrix

| Bereich | Go275-Stand | Grenze / Nachweis |
|---|---|---|
| Netify-Protokoll-ID-Namespace | Teilmenge der tatsächlich implementierten Go-Dissektoren | Historischer öffentlicher Netify Agent 4.5.13 als Referenz; keine vollständige Protokoll-Datenbank |
| Anwendungs- und Master-Protokoll-ID | Separate IDs, z. B. HTTPS/TLS, DOT/TLS, SMTPS/TLS, mDNS/DNS | Mapping-, Persistenz- und Aggregator-Tests |
| TLS-Dienstport-Remapping | Historische Netify-Tabelle nach validierter ClientHello | IPv4-/IPv6-BPF- und ClientHello-Tests; Port alleine klassifiziert nicht |
| `[protocols]`-Policy | `ALL`, include/exclude, begrenzte Netify-ID→nDPI-Detektor-Rückabbildung und Detektor-Bitmasken | Tests für TLS-Master, synthetische TLS-Kinder, DNS/mDNS/LLMNR, numerische IDs und base-0 Parsing; fehlerhafte Policy schaltet native Klassifikation ab |
| `dpi.map` | Erweitertes 5-Spaltenformat plus Legacy-3-Spaltenleser | Roundtrip- und Negativtests |
| Aggregator | Protokoll-/Master-IDs bleiben bis `FlowRow` erhalten | Flow-Metadaten- und Präzedenztests |
| NAT-/Tuple-Abgleich | Beide Tuple-Richtungen und Konfliktprüfung | Vorhandene Native-DPI-Map-Tests |
| Fastpath/Lifecycle | Native DPI-Flows werden pro Poll neu aufgelöst | Regressionstest gegen abgelaufene `dpi.map`-Labels |
| Netify/nDPI Detection API | Nicht portiert | Kein `ndpi_detection_process_packet`, keine `ndpi_detection_giveup`-Implementierung |
| nDPI Flow-Risiken | Teilweise portiert | nDPI-4.6 Risk-Bitmap/Netify-Risk-ID-Mapping, Severity/Client-Server-Scores, TLS-ClientHello-Risiken und ausgewählte HTTP-Request-Risiken (numerischer IPv4-Host, User-Agent, Crawler/Bot, verdächtige Header, PHP-/WebShell-URL und Dot-Path); übrige HTTP/DNS/SSH/SMB/ASN/DGA-Risikodetektion fehlt |
| nDPI Kategorien/Breeds/Signaturen | Nicht portiert | Nur unabhängige Wire-Recognizer aus vorherigen Releases |
| QUIC/DoQ-ALPN-Detektion | Teilweise portiert | Authentifizierter QUIC ClientHello mit `doq`/`doq-*` wird als Netify DOQ (261) über nDPI-Detektor DOH_DOT (196) klassifiziert; andere ALPNs bleiben QUIC; Flow-/Tuple-/TTL-Bindung und Policy-Test vorhanden; keine komplette DoQ-Sessionvalidierung |
| Netify Agent v5 Multi-Engine Registry | Teilweise portiert | Zwei unabhängige Go-Engines (Protokollklassifikation und TLS/SNI-Metadaten) werden synchron und prioritätsgeordnet auf jedes Paket angewandt; Dynamic-UDP-Port-Vereinigung und Flush über alle Engines; echter nDPI-Engine, native Skeleton-Engine und originales Flow-State-/Event-Modell fehlen |
| Netifyd Plugin-/Capture-/Conntrack-Lifecycle | Teilweise bestehende Traffic-Chart-Implementierung | Keine vollständige ABI-/Plugin-Parität |
| Abhängigkeiten / Build | Keine Drittanbieter-Go-Module, keine Go-Sum-Datei, kein Vendor-Baum; Standardbibliothek und CGO-freier Build | `go list -deps`, `go.mod`, Cross-Builds; OpenWrt-Kernel-/System-Schnittstellen bleiben Zielsystemvoraussetzungen |

## Verifikationsstatus Go275

Go275-Verifikationslauf am 29. November 2026:

- HTTP-Risikoregeln aus nDPI 4.6, TCP-Reassemblierung, `dpi.map`-Roundtrip, Netify-Risk-IDs und Flow-Metadatenintegration: **PASS**.
- HTTP-Policy-Negativtest `ALL=exclude`: **PASS**.
- Gezielter DPI-/nDPI-/QUIC-/TLS-Regressionslauf: **PASS**.
- Race-Lauf der neuen HTTP-Risikoregressionen: **PASS**.
- `go test ./... -run '^$'`: **PASS** (alle Pakete kompilieren).
- `go vet ./...`, `go build ./...`, `go mod verify`: **PASS**.
- Abhängigkeitsinventur mit `go list -deps`: nur lokale Projektpakete plus Go-Standardbibliothek; keine Drittanbieter-Module, keine Go-Sum-Datei, kein Vendor-Baum, keine cgo-Imports: **PASS**.
- CGO-freie Linux-Cross-Builds AMD64/ARM64/ARMv7/MIPSLE-softfloat: **PASS**.
- AMD64-Binary ist statisch gelinkt; `ldd` meldet „not a dynamic executable“: **PASS**.
- OpenWrt-Rezept-/Abhängigkeitsprüfung: **PASS**.
- R7800-SDK-Helfermock (Feed-Pins, Cleanup, IPK-Erkennung): **PASS**.
- OpenWrt Build/Prepare/Compile-Mock: **TIMEOUT nach 300 Sekunden** bei der ersten Go-Kompilierung; nicht als bestanden gewertet.
- Vollständiges `go test ./... -count=1` wurde für Go275 in diesem Lauf nicht ausgeführt.
- Echter OpenWrt-SDK/IPK-Build: offen.
- Routerinstallation und NSS/PPE-Hardwareabnahme: offen.

**Abnahmeziel:** vollständige funktionale 1:1-Parität mit den öffentlich verfügbaren Netifyd-/nDPI-Funktionen. Go275 ist ein abgegrenzter weiterer Portierungsschritt.

**Unabhängige Ersatzimplementierung:** Es wird keine `libndpi`-Bibliothek eingebunden. Die Portierung rekonstruiert Detektoren und Adapterlogik in Go mit möglichst wenig Abhängigkeiten; Go275 hat keine Drittanbieter-Go-Module und läuft mit `CGO_ENABLED=0`.
