# Paritätsmatrix Go281 – eigenständige Netifyd-/nDPI-Ersatzimplementierung

Go281 trennt SMBV1 und SMBV23 in der nativen Go-Klassifikation und ergänzt die
zugehörigen Netify-/nDPI-Protokoll- und Master-IDs. Das Projekt ersetzt
ausgewählte Netifyd-/nDPI-Funktionen eigenständig in Go; es linkt oder wrapped
die Originalbibliotheken nicht. Vollständige 1:1-Parität ist noch nicht
behauptet oder erreicht.

## Funktionsmatrix

| Bereich | Go281-Stand | Grenze / Nachweis |
|---|---|---|
| Abhängigkeiten | Go-Standardbibliothek, CGO-frei; keine Drittanbieter-Go-Module | `go.mod`, Paketvalidator, Build-Prüfungen |
| Netify-Protokoll-/Master-ID | Teilmenge implementierter Go-Dissektoren; SMBV1 16, SMBV23 41, NETBIOS-Master 10 | Historischer öffentlicher Netify Agent 4.5.13 als Verhaltensreferenz; keine vollständige ID-Datenbank |
| nDPI-Detector-ID/Policy | Teilweise Netify-ID→nDPI-Detektor-Rückabbildung; `SMB`-Familienregel plus separate SMBV1-/SMBV23-Overrides | Parser-, Mapping- und Policy-Tests |
| DPI-Engine-Registry | Zwei priorisierte unabhängige Go-Engines | Echter nDPI- und nativer Skeleton-Engine sowie originales Flow-/Eventmodell fehlen |
| TCP-Reassembly | Begrenzter richtungsspezifischer Reassembler für unterstützte Parser | Fragmentierungs-, Retransmit-, Gap- und TTL-Tests; kein vollständiger TCP-Stack |
| SMB-Klassifikation | SMBV1/SMBV23 mit getrennten App-/Detector-IDs und NETBIOS-Master; TCP/445, vollständige RFC-1002 Session Frames | Go-Prüfung vollständiger Frames ist absichtlich strenger als nDPI-Paket-Prefix-Heuristik; TCP/139 und direkt gehostete Frames fehlen |
| SMB1-NEGOTIATE-Lifecycle | SMB1 `0x72` wird konsumiert, nicht klassifiziert; spätere SMB1-Kommandos werden auch nach initialer SMB-Erkennung weiterverarbeitet | Kein vollständiger SMB Session-/Command-State-Machine-Ersatz |
| SMB-Risiko | nDPI-4.6 `SMB_INSECURE_VERSION` für validierte SMB1-Nicht-NEGOTIATE-Nachrichten auf TCP/445; SMB2/3 und NEGOTIATE ausgenommen | Keine weiteren SMB-spezifischen Risiken |
| SMB-Risikoausgabe | nDPI-Risk-Bit, Netify-Risk-ID, Severity-/Scorepfad und bidirektionale Flow-Map | Dialect-, Signing-, Encryption-, NTLMSSP-, Share-/Pipe-Metadaten und SMB2/3-Extra-Packet-Analyse fehlen |
| DNS/UDP | Port 53 und erfolgreiche strikte DNS-Wire-Validierung | Keine beliebigen Ports; DNS-Fragmente werden nicht klassifiziert |
| DNS/TCP | Port 53, zweibyte-Längenpräfix und begrenzte Stream-Reassembly | Definierte maximale Stream-/Framegröße; kein vollständiger nDPI-DNS-State-Machine-Ersatz |
| DNS-Risiken | RCODE ungleich null; obsolete Antwort-RR-Typen aus nDPI-4.6-Liste; UDP-Payload >512 und EDNS0-Limit | DNS-Fragmentierung, DGA, Domain-Reputation und weitere DNS-Risiken fehlen |
| EDNS0 | UDP-Payload-Größe aus Antwort-OPT-Record wird am Flow gehalten | Keine vollständige RFC-6891-/EDNS-Optionsauswertung |
| HTTP/1.x-Struktur | Vollständige Headersektion wird vor Erkennung validiert; Status 100–509 | Kein HTTP/2-Frameparser, kein HTTP/3 |
| HTTP Request-Risiken | Numeric IPv4 Host, ausgewählte UA-/Crawler-/Bot-Regeln, ausgewählte verdächtige Header, PHP-/WebShell-/Dot-Path-Regeln | Nur validierte/reassemblierte HTTP/1.x-Nachrichten |
| HTTP Response-Risiken | Status 400–509; veraltetes Apache <2.4.0 und nginx <1.22.0 | Antwortseite wird nach Request-Klassifikation begrenzt verarbeitet und aktualisiert beide Tuple-Richtungen |
| SSH-Erkennung | RFC-4253-Identifikationszeile auf TCP/22 und TCP/830 | Keine vollständige SSH-Sessionmaschine; Serviceportauswahl bleibt begrenzt |
| SSH-Risiken | Versionsregeln für OpenSSH, Apache MINA SSHD, FileZilla, Paramiko und Dropbear sowie sechs obsolete Cipher aus Client-/Server-KEXINIT | Kein HASSH, keine Host-Key-Fingerprints, keine vollständige SSH-KEX-State-Machine |
| nDPI Risk-Bitmap | Teilmenge nDPI 4.6; Netify-Risk-ID-Mapping und Severity-/Client-/Server-Scores | Andere HTTP-, DNS-, SSH-, SMB-, TLS-, ASN-, DGA- und Reputation-Risiken fehlen |
| TLS/QUIC Metadaten | ClientHello/SNI, ausgewählte TLS-Fingerprints, QUIC Initial und DoQ-ALPN | Keine vollständige TLS-/QUIC-Sessionmaschine |
| Weitere Protokolle | Eigenständige Parser für die im README dokumentierte Teilmenge | Nicht implementierte Protokolle, vollständige Signaturen, Kategorien und Breeds fehlen |
| Netifyd Integration | Teilweise Registry-/Lifecycle-/DPI-map-/Aggregator-Kopplung | Vollständiges Plugin-, Capture-, Conntrack- und Eventmodell nicht portiert |

## Verifikation Go281

- SMBV1/SMBV23-ID-/Master-Zuordnung, separater Detector und TLS-ALPN:
  **PASS**.
- SMB1 NEGOTIATE wird nicht klassifiziert; späteres SMB1-Kommando nach
  initialer Erkennung: **PASS**.
- NEGOTIATE + Folgekommando in einem TCP-Segment: **PASS**.
- SMB2/3, TCP/139, direkt gehostete Payload, fehlerhafter Port und
  abgeschnittener Frame als Negativfälle: **PASS**.
- SMB-Familien-Policy und separates `SMBV1=exclude`: **PASS**.
- Bidirektionale Flow-Map, Netify-Risk-ID und Scorepfad: **PASS**.
- Fokussierte SMB-/Policy-/Registry-/TLS-ALPN-/Native-DPI-/DNS-/HTTP-/SSH-/
  QUIC-Regressionsgruppe: **PASS**.
- Fokussierte SMB-Race-Tests: **PASS**.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...` und
  `go mod verify`: **PASS**.
- OpenWrt-Rezeptvalidator: **PASS**.
- OpenWrt Build/Prepare/Compile-Mocks: Legacy-Go und versionierter Go **PASS**;
  ARMv7-Mock-Lauf beim Kompilieren zeitbegrenzt und nicht bestanden.
- R7800-SDK-Orchestrierungsmock: **PASS** (kein echter SDK-Build).
- Statische CGO-freie Cross-Builds `linux/amd64`, `linux/arm64`,
  `linux/arm`/ARMv7 und `linux/mipsle`/softfloat: **PASS**.
- `go test ./... -count=1` überschritt das 300-Sekunden-Zeitlimit;
  `cmd/trafficchartd` war erfolgreich, `internal/traffic` wurde nicht
  vollständig beendet. Der vollständige Testlauf gilt nicht als bestanden.
- Echtes OpenWrt-SDK-/IPK-Build, Routerinstallation und NSS/PPE-Hardwareabnahme:
  separate Abnahme-Gates.

## Ziel

Weiterer Ersatz von nDPI-/Netifyd-Verhalten in eigenständigem Go, nicht Linken
oder Wrappen der Originalbibliotheken. Jeder portierte Detektor soll einen
festgelegten Referenzstand, begrenzte Zustandsverwaltung, positive und
negative Wire-Tests sowie eine Verifikation der Flow-Metadaten erhalten.
