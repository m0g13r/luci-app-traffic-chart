# Paritätsmatrix Go280 – eigenständige Netifyd-/nDPI-Ersatzimplementierung

Go280 ergänzt den nativen Go-DPI-Pfad um die ausgewählte nDPI-4.6-Regel
`SMB_INSECURE_VERSION` einschließlich des post-classification SMB-Lifecycle.
Das Projekt ersetzt ausgewählte Netifyd-/nDPI-Funktionen eigenständig in Go;
es linkt oder wrapped die Originalbibliotheken nicht. Vollständige 1:1-Parität
ist noch nicht erreicht.

## Funktionsmatrix

| Bereich | Go280-Stand | Grenze / Nachweis |
|---|---|---|
| Abhängigkeiten | Go-Standardbibliothek, CGO-frei; keine Drittanbieter-Go-Module | `go.mod`, `go list -deps`, Paketvalidator |
| Netify-Protokoll-/Master-ID | Teilmenge implementierter Go-Dissektoren | Historischer öffentlicher Netify Agent 4.5.13 als Verhaltensreferenz; nicht vollständige ID-Datenbank |
| nDPI-Detector-ID/Policy | Teilweise Netify-ID→nDPI-Detektor-Rückabbildung, Include-/Exclude-Regeln | Parser-, Mapping- und Policy-Tests |
| DPI-Engine-Registry | Zwei priorisierte unabhängige Go-Engines | Echter nDPI- und nativer Skeleton-Engine sowie originales Flow-/Eventmodell fehlen |
| TCP-Reassembly | Begrenzter richtungsspezifischer Reassembler für unterstützte Parser | Fragmentierungs-, Retransmit-, Gap- und TTL-Tests; kein vollständiger TCP-Stack |
| SMB-Erkennung | SMB1/SMB2-Header, RFC 1002 Session-Message-Framing, TCP/139 und TCP/445 | Kein vollständiger SMB-Negotiate-/Dialect-/Signing-/Sessionparser |
| SMB-Risiko | nDPI-4.6 `SMB_INSECURE_VERSION`: vollständige SMB1-Session-Message auf TCP/445; SMB_COM_NEGOTIATE ausgenommen; spätere SMB-Pakete nach Klassifikation bleiben prüfbar | SMB2/3, TCP/139 und direkt gehostete SMB-Frames setzen dieses Risiko nicht; keine SMBV1-/SMBV23-spezifischen Detector-/Master-IDs |
| SMB-Risikoausgabe | nDPI-Risk-Bit, Netify-Risk-ID, vorhandener Severity-/Scorepfad und bidirektionale Flow-Map | Keine weiteren SMB-spezifischen Risiken oder SMB-Metadaten |
| DNS/UDP | Port 53 und erfolgreiche strikte DNS-Wire-Validierung | Keine beliebigen Ports; DNS-Fragmente werden nicht klassifiziert |
| DNS/TCP | Port 53, zweibyte-Längenpräfix und begrenzte Stream-Reassembly | Definierte maximale Stream-/Framegröße; kein vollständiger nDPI DNS-State-Machine-Ersatz |
| DNS-Risiken | RCODE ungleich null; obsolete Antwort-RR-Typen aus nDPI-4.6-Liste; UDP-Payload >512 und EDNS0-Limit | DNS-Fragmentierung, DGA, Domain-Reputation und weitere DNS-Risiken fehlen |
| EDNS0 | UDP-Payload-Größe aus Antwort-OPT-Record wird am Flow gehalten | Keine vollständige RFC-6891-/EDNS-Optionsauswertung |
| HTTP/1.x-Struktur | Vollständige Headersektion wird vor Erkennung validiert; Status 100–509 | Kein HTTP/2-Frameparser, kein HTTP/3 |
| HTTP Request-Risiken | Numeric IPv4 Host, ausgewählte UA-/Crawler-/Bot-Regeln, ausgewählte verdächtige Header, PHP-/WebShell-/Dot-Path-Regeln | Nur validierte/reassemblierte HTTP/1.x-Nachrichten |
| HTTP Response-Risiken | Status 400–509; veraltetes Apache <2.4.0 und nginx <1.22.0 | Antwortseite wird nach Request-Klassifikation begrenzt verarbeitet und aktualisiert beide Tuple-Richtungen |
| SSH-Erkennung | RFC-4253-Identifikationszeile auf TCP/22 und TCP/830 | Keine vollständige SSH-Sessionmaschine; Serviceportauswahl bleibt begrenzt |
| SSH-Risiken | Versionsregeln für OpenSSH, Apache MINA SSHD, FileZilla, Paramiko und Dropbear sowie sechs obsolete Cipher aus Client-/Server-KEXINIT | Kein HASSH, keine Host-Key-Fingerprints, keine vollständige SSH-KEX-State-Machine |
| nDPI Risk-Bitmap | Teilmenge nDPI 4.6; Netify-Risk-ID-Mapping und Severity/Client-/Server-Scores | Andere HTTP-, DNS-, SSH-, SMB-, TLS-, ASN-, DGA- und Reputation-Risiken fehlen |
| TLS/QUIC Metadaten | ClientHello/SNI, ausgewählte TLS-Fingerprints, QUIC Initial und DoQ-ALPN | Keine vollständige TLS-/QUIC-Sessionmaschine |
| Weitere Protokolle | Eigenständige Parser für die im README dokumentierte Teilmenge | Nicht implementierte Protokolle, vollständige Signaturen, Kategorien und Breeds fehlen |
| Netifyd Integration | Teilweise Registry-/Lifecycle-/DPI-map-/Aggregator-Kopplung | Vollständiges Plugin-, Capture-, Conntrack- und Eventmodell nicht portiert |

## Verifikation Go280

- SMB1 positive Tests für Session Setup und Tree Connect: **PASS**.
- SMB1 NEGOTIATE-Ausschluss, SMB2, TCP/139, direkt gehostete Payload,
  ungültiger Port und abgeschnittener Frame: **PASS**.
- SMB nach initialer NEGOTIATE-Klassifikation weiterdissektiert: **PASS**.
- Bidirektionale Flow-Map, Netify-SMB-Risk-ID und Scorepfad: **PASS**.
- Fokussierte SMB-/Native-DPI-/DNS-/HTTP-/SSH-/TLS-/QUIC-Regressionsgruppe:
  **PASS**.
- Fokussierte SMB-Race-Tests (`go test -race ... -run 'SMB'`): **PASS**.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...` und
  `go mod verify`: **PASS**.
- OpenWrt-Rezeptvalidator, Legacy-/versionierte Go Build/Prepare/Compile-Mocks,
  R7800-ARMv7-Mock und R7800-SDK-Orchestrierungsmock: **PASS** (kein IPK
  erzeugt, kein echter SDK-Build).
- Statische CGO-freie Cross-Builds AMD64, ARM64, ARMv7 und MIPSLE-softfloat:
  **PASS**.
- Ein breiterer kombinierter Race-Lauf überschritt das 300-Sekunden-Zeitlimit;
  er wird nicht als bestanden gewertet.
- Vollständige `go test ./...`, echter OpenWrt-SDK-/IPK-Build,
  Routerinstallation und NSS/PPE-Hardwareabnahme: separate Abnahme-Gates.

## Ziel

Weiterer Ersatz von nDPI-/Netifyd-Verhalten in eigenständigem Go, nicht Linken
oder Wrappen der Originalbibliotheken. Jeder portierte Detektor soll einen
festgelegten Referenzstand, begrenzte Zustandsverwaltung, positive und negative
Wire-Tests sowie eine Verifikation der Flow-Metadaten erhalten.
