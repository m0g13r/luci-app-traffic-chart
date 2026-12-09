# Paritätsmatrix Go277 – eigenständige Netifyd-/nDPI-Ersatzimplementierung

Go277 erweitert die unabhängige Go-Neuimplementierung um nativen DNS/UDP- und
DNS/TCP-Dissector sowie ausgewählte nDPI-4.6-DNS-Risikoregeln. Ziel bleibt die
funktionale 1:1-Ersetzung der benötigten Netifyd-/nDPI-Funktionen mit möglichst
wenigen Abhängigkeiten; `libndpi`, `libpcap` und cgo sind ausdrücklich keine
Voraussetzung. Vollständige Parität ist noch nicht erreicht.

## Funktionsmatrix

| Bereich | Go277-Stand | Grenze / Nachweis |
|---|---|---|
| Abhängigkeiten | Go-Standardbibliothek, CGO-frei; keine Drittanbieter-Go-Module | `go.mod`, `go list -deps`, Paketvalidator |
| Netify-Protokoll-/Master-ID | Teilmenge implementierter Go-Dissektoren | Historischer öffentlicher Netify Agent 4.5.13 als Verhaltensreferenz; nicht vollständige ID-Datenbank |
| nDPI-Detector-ID/Policy | Teilweise Netify-ID→nDPI-Detektor-Rückabbildung, Include-/Exclude-Regeln | Parser-, Mapping- und Policy-Tests |
| DPI-Engine-Registry | Zwei priorisierte unabhängige Go-Engines | Echter nDPI- und nativer Skeleton-Engine sowie originales Flow-/Eventmodell fehlen |
| TCP-Reassembly | Begrenzter richtungsspezifischer Reassembler für unterstützte Parser | Fragmentierungs-, Retransmit-, Gap- und TTL-Tests; kein vollständiger TCP-Stack |
| DNS/UDP | Port 53 und erfolgreiche strikte DNS-Wire-Validierung | Keine beliebigen Ports; DNS-Fragmente werden nicht klassifiziert |
| DNS/TCP | Port 53, zweibyte-Längenpräfix und begrenzte Stream-Reassembly | Definierte maximale Stream-/Framegröße; kein vollständiger nDPI DNS-State-Machine-Ersatz |
| DNS-Risiken | RCODE ungleich null; obsolete Antwort-RR-Typen aus nDPI-4.6-Liste; UDP-Payload >512 und EDNS0-Limit | DNS-Fragmentierung, DGA, Domain-Reputation und weitere DNS-Risiken fehlen |
| EDNS0 | UDP-Payload-Größe aus Antwort-OPT-Record wird am Flow gehalten | Keine vollständige RFC-6891-/EDNS-Optionsauswertung |
| HTTP/1.x-Struktur | Vollständige Headersektion wird vor Erkennung validiert; Status 100–509 | Kein HTTP/2-Frameparser, kein HTTP/3 |
| HTTP Request-Risiken | Numeric IPv4 Host, ausgewählte UA-/Crawler-/Bot-Regeln, ausgewählte verdächtige Header, PHP-/WebShell-/Dot-Path-Regeln | Nur validierte/reassemblierte HTTP/1.x-Nachrichten |
| HTTP Response-Risiken | Status 400–509; veraltetes Apache <2.4.0 und nginx <1.22.0 | Antwortseite wird nach Request-Klassifikation begrenzt verarbeitet und aktualisiert beide Tuple-Richtungen |
| nDPI Risk-Bitmap | Teilmenge nDPI 4.6; Netify-Risk-ID-Mapping und Severity/Client-/Server-Scores | Andere HTTP-, DNS-, SSH-, SMB-, TLS-, ASN-, DGA- und Reputation-Risiken fehlen |
| TLS/QUIC Metadaten | ClientHello/SNI, ausgewählte TLS-Fingerprints, QUIC Initial und DoQ-ALPN | Keine vollständige TLS-/QUIC-Sessionmaschine |
| Weitere Protokolle | Eigenständige Parser für die im README dokumentierte Teilmenge | Nicht implementierte Protokolle, vollständige Signaturen, Kategorien und Breeds fehlen |
| Netifyd Integration | Teilweise Registry-/Lifecycle-/DPI-map-/Aggregator-Kopplung | Vollständiges Plugin-, Capture-, Conntrack- und Eventmodell nicht portiert |

## Verifikation Go277

- Neue DNS-Wire- und Risikoregeltests: **PASS**.
- DNS/UDP- und DNS/TCP-Klassifikation mit validierter Nutzlast: **PASS**.
- DNS/TCP-Segment-Reassembly und nachträgliche Response-Auswertung: **PASS**.
- DNS-RCODE-, obsolete RR- und UDP-Großpaket-Risiken einschließlich EDNS0-Flowzustand: **PASS**.
- Persistenz beider Tuple-Richtungen sowie Netify-Risk-IDs und Risk-Scores: **PASS**.
- Fokussierte DPI-/DNS-/HTTP-/QUIC-/TLS-Regressionsgruppen: **PASS**.
- Isolierte DNS-Race-Tests: **PASS**.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...`, `go mod verify`: **PASS**.
- Externe Go-Abhängigkeiten: keine; nur die lokalen Projektpakete werden importiert.
- OpenWrt-Rezeptvalidator, R7800-SDK-Orchestrierungsmock und Build/Prepare/
  Build/Compile-Mock für Legacy-Go, versioniertes Go und R7800-ARMv7: **PASS**;
  der Mock erzeugt ausdrücklich kein IPK.
- CGO-freie Cross-Builds AMD64, ARM64, ARMv7 und MIPSLE-softfloat: **PASS**;
  AMD64 ist statisch gelinkt.
- Vollständige `go test ./... -count=1`, echter OpenWrt-SDK-/IPK-Build,
  Routerinstallation und NSS/PPE-Hardwareabnahme: offen.

## Ziel

Weiterer Ersatz von nDPI-/Netifyd-Verhalten in eigenständigem Go, nicht Linken
oder Wrappen der Originalbibliotheken. Jeder portierte Detektor soll einen
festgelegten Referenzstand, begrenzte Zustandsverwaltung, positive und negative
Wire-Tests sowie eine Verifikation der Flow-Metadaten erhalten.
