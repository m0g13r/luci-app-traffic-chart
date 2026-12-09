# Paritätsmatrix Go274 – Netifyd/nDPI-Portierung

Go274 portiert zusätzliche Netifyd-/nDPI-Adaptersemantik und integriert sie bis zur Flow-Ausgabe. Vollständige nDPI- oder Netifyd-Parität ist ausdrücklich **nicht** erreicht.

## Funktionsmatrix

| Bereich | Go274-Stand | Grenze / Nachweis |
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
| nDPI Flow-Risiken | Teilweise portiert | nDPI-4.6 Risk-Bitmap/Netify-Risk-ID-Mapping, Severity/Client-Server-Scores und TLS-ClientHello-Risiken (obsolete Version, fehlendes ALPN, fehlendes SNI); übrige HTTP/DNS/SSH/SMB/ASN/DGA-Risikodetektion fehlt |
| nDPI Kategorien/Breeds/Signaturen | Nicht portiert | Nur unabhängige Wire-Recognizer aus vorherigen Releases |
| QUIC/DoQ-ALPN-Detektion | Teilweise portiert | Authentifizierter QUIC ClientHello mit `doq`/`doq-*` wird als Netify DOQ (261) über nDPI-Detektor DOH_DOT (196) klassifiziert; andere ALPNs bleiben QUIC; Flow-/Tuple-/TTL-Bindung und Policy-Test vorhanden; keine komplette DoQ-Sessionvalidierung |
| Netify Agent v5 Multi-Engine Registry | Teilweise portiert | Zwei unabhängige Go-Engines (Protokollklassifikation und TLS/SNI-Metadaten) werden synchron und prioritätsgeordnet auf jedes Paket angewandt; Dynamic-UDP-Port-Vereinigung und Flush über alle Engines; echter nDPI-Engine, native Skeleton-Engine und originales Flow-State-/Event-Modell fehlen |
| Netifyd Plugin-/Capture-/Conntrack-Lifecycle | Teilweise bestehende Traffic-Chart-Implementierung | Keine vollständige ABI-/Plugin-Parität |

## Verifikationsstatus Go274

Go274-Verifikationslauf am 29. November 2026:

- Gezielte Netify-/nDPI-Adaptertests: **PASS**.
- QUIC DoQ ClientHello-ALPN-Erkennung (`doq`, `doq-i00`, `doq-i02`) und Negativtest für `h3`: **PASS**.
- Kombinierter DPI-/QUIC-/TLS-Adapter-Testlauf: **PASS**.
- Fokussierter Race-Lauf der beiden neuen DoQ-Regressionsgruppen: **PASS**.
- DPI-Engine-Registry-Prioritätsdispatch, Dispatch an alle Engines, Registration, dynamic UDP ports und Flush: **PASS**.
- Ende-zu-Ende: simultane HTTPS-Klassifikation und SNI/JA3-Erfassung aus demselben ClientHello sowie Flush aller Engine-Maps: **PASS**.
- TLS-Metadaten-Engine: Fragment-/unmatched-ServerHello-Negativtests: **PASS**.
- nDPI-ähnlicher Flow packet budget / give-up regressions: **PASS**.
- Native DPI-/BPF-Tests aus Go273: **PASS**.
- Neuer kombinierter Race-Lauf mit QUIC/DoQ: **TIMEOUT nach 300 Sekunden**, nicht als bestanden gewertet.
- `go test ./internal/traffic -run '^$' -count=1`: **PASS** (Paket-Testkompilierung).
- `go test ./... -run '^$'`: **PASS** (alle Pakete kompilieren).
- `go vet ./...`: **PASS**.
- `go build ./...`: **PASS**.
- `go mod verify`: **PASS**.
- Cross-Build AMD64/ARM64/ARMv7/MIPSLE-softfloat: **PASS** (CGO-frei, Linux; MIPSLE separat nach Zeitlimit im gebündelten Lauf bestanden).
- OpenWrt-Rezept-/Layoutprüfung: **PASS**.
- OpenWrt Legacy-/versionierte-Go-Buildmocks und R7800-ARMv7-Mock: **PASS**.
- R7800-SDK-Helfermock: **PASS**.
- `go test ./... -count=1` auf Go274: **TIMEOUT nach 300 Sekunden**; `cmd/trafficchartd` meldete PASS, die große `internal/traffic`-Laufzeitsuite konnte nicht abgeschlossen werden.
- Echter OpenWrt-SDK/IPK-Build: offen.
- Routerinstallation und NSS/PPE-Hardwareabnahme: offen.

**Abnahmeziel:** vollständige funktionale 1:1-Parität mit den öffentlich verfügbaren Netifyd-/nDPI-Funktionen. Go274 ist ein abgegrenzter weiterer Portierungsschritt.
