# Paritätsmatrix Go276 – eigenständige Netifyd-/nDPI-Ersatzimplementierung

Go276 setzt die unabhängige Go-Neuimplementierung fort. Ziel bleibt die funktionale 1:1-Ersetzung der für das Projekt benötigten Netifyd-/nDPI-Funktionen, mit möglichst wenigen Abhängigkeiten und ohne `libndpi`, `libpcap` oder cgo. Vollständige Parität ist ausdrücklich noch nicht erreicht.

## Funktionsmatrix

| Bereich | Go276-Stand | Grenze / Nachweis |
|---|---|---|
| Abhängigkeiten | Go-Standardbibliothek, CGO-frei; keine Drittanbieter-Go-Module | `go.mod`, `go list -deps`, Paketvalidator |
| Netify-Protokoll-/Master-ID | Teilmenge implementierter Go-Dissektoren | Historischer öffentlicher Netify Agent 4.5.13 als Verhaltensreferenz; nicht vollständige ID-Datenbank |
| nDPI-Detector-ID/Policy | Teilweise Netify-ID→nDPI-Detektor-Rückabbildung, Include-/Exclude-Regeln | Parser-, Mapping- und Policy-Tests |
| DPI-Engine-Registry | Zwei priorisierte unabhängige Go-Engines | Echter nDPI- und nativer Skeleton-Engine sowie originales Flow-/Eventmodell fehlen |
| TCP-Reassembly | Begrenzter richtungsspezifischer Reassembler für unterstützte Parser | Fragmentierungs-, Retransmit-, Gap- und TTL-Tests; kein vollständiger TCP-Stack |
| HTTP/1.x-Struktur | Vollständige Headersektion wird vor Erkennung validiert; Status 100–509 | Kein HTTP/2-Frameparser, kein HTTP/3 |
| HTTP Request-Risiken | Numeric IPv4 Host, ausgewählte UA-/Crawler-/Bot-Regeln, ausgewählte verdächtige Header, PHP-/WebShell-/Dot-Path-Regeln | nDPI-4.6-Regeln werden nur für validierte/reassemblierte HTTP/1.x-Nachrichten angewandt |
| HTTP Response-Risiken | Status 400–509; veraltetes Apache <2.4.0 und nginx <1.22.0 | Antwortseite wird auch nach initialer HTTP-Klassifikation begrenzt verarbeitet und aktualisiert beide Tuple-Richtungen; Wordpress-Request/Response-Korrelation und vollständige Content-Prüfung fehlen |
| nDPI Risk-Bitmap | Teilmenge nDPI 4.6; Netify-Risk-ID-Mapping und Severity/Client-/Server-Scores | Andere HTTP-, DNS-, SSH-, SMB-, TLS-, ASN-, DGA- und Reputation-Risiken fehlen |
| TLS/QUIC Metadaten | ClientHello/SNI, ausgewählte TLS-Fingerprints, QUIC Initial und DoQ-ALPN | Keine vollständige TLS-/QUIC-Sessionmaschine |
| Weitere Protokolle | Eigenständige Parser für die in README dokumentierte Teilmenge | Nicht implementierte Protokolle, vollständige Signaturen, Kategorien und Breeds fehlen |
| Netifyd Integration | Teilweise Registry-/Lifecycle-/DPI-map-/Aggregator-Kopplung | Vollständiges Plugin-, Capture-, Conntrack- und Eventmodell nicht portiert |

## Verifikation Go276

- HTTP-Request- und HTTP-Response-Risiko-Tests: **PASS**.
- Nachträgliche HTTP-Antwort-Risiken nach Request-Klassifikation, einschließlich Persistenz beider Tuple-Richtungen, Netify-Risk-IDs und Score-Zuweisung: **PASS**.
- Fokussierter DPI-/QUIC-/TLS-Regressionslauf: **PASS**.
- Isolierte Race-Tests für Request-/Response-Risikoregeln und bidirektionale Flow-Korrelation: **PASS**. Ein größerer kombinierter Race-Aufruf überschritt das 300-Sekunden-Limit und wird nicht als bestanden gewertet.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...`, `go mod verify`: **PASS**.
- OpenWrt-Rezept-/Abhängigkeitsprüfung und R7800-SDK-Orchestrierungsmock: **PASS**.
- OpenWrt Build/Prepare/Compile-Mock: Legacy-Go und versioniertes Go **PASS**; kombinierter Lauf beim R7800-ARMv7-Mock durch 300-Sekunden-Limit beendet. Ein vorheriger kompletter Dreifach-Mock war erfolgreich; der aktuelle ARMv7-Quellstand wurde separat erfolgreich CGO-frei gebaut. Keine IPK-Erzeugung.
- CGO-freie Cross-Builds AMD64, ARM64, ARMv7 und MIPSLE-softfloat: **PASS**; AMD64 statisch gelinkt.
- Vollständige `go test ./... -count=1`, echter OpenWrt-SDK/IPK-Build, Routerinstallation sowie NSS/PPE-Hardwareabnahme: offen.

## Ziel

Weiterer Ersatz von nDPI-/Netifyd-Verhalten in eigenständigem Go, nicht Linken oder Wrappen der Originalbibliotheken. Jeder portierte Detektor soll einen dokumentierten Referenzstand, begrenzte Zustandsverwaltung, positive und negative Wire-Tests und eine Verifikation der Flow-Metadaten erhalten.
