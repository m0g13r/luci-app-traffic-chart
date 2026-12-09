# Paritätsmatrix Go283 – eigenständige Netifyd-/nDPI-Ersatzimplementierung

Go283 portiert die nDPI-4.6-Regel `DNS_FRAGMENTED` in den bestehenden,
eigenständigen Go-DNS-/IP-Fragmentpfad. Die ursprüngliche Fragmentprovenienz
bleibt auch nach erfolgreicher IPv4-/IPv6-Reassembly erhalten und wird als
Netify-Risiko in beiden Flow-Richtungen ausgegeben. Go283 baut auf den
vorherigen DNS-, HTTP-, SSH-, SMB-, TLS- und QUIC-Portierungen auf. Es werden
keine Originalbibliotheken gelinkt oder gewrappt; vollständige 1:1-Parität ist
noch nicht erreicht.

## Funktionsmatrix

| Bereich | Go283-Stand | Grenze / Nachweis |
|---|---|---|
| Abhängigkeiten | Go-Standardbibliothek, CGO-frei; keine Drittanbieter-Go-Module | `go.mod`, Paketvalidator, Build-Prüfungen |
| Netify-Protokoll-/Master-ID | Teilmenge implementierter Go-Dissektoren; SMBV1 16, SMBV23 41, NETBIOS-Master 10 | Historischer öffentlicher Netify Agent 4.5.13 als Verhaltensreferenz; keine vollständige ID-Datenbank |
| nDPI-Detector-ID/Policy | Teilweise Netify-ID→nDPI-Detektor-Rückabbildung; SMB-Familienregel mit separaten SMBV1-/SMBV23-Overrides | Parser-, Mapping- und Policy-Tests |
| DPI-Engine-Registry | Zwei priorisierte unabhängige Go-Engines | Echter nDPI- und nativer Skeleton-Engine sowie originales Flow-/Eventmodell fehlen |
| TCP-Reassembly | Begrenzter richtungsspezifischer Reassembler für unterstützte Parser | Fragmentierungs-, Retransmit-, Gap- und TTL-Tests; kein vollständiger TCP-Stack |
| IP-Reassembly | IPv4-/IPv6-Fragment-Reassembly; das nDPI-DNS-Fragmentmerkmal wird am Transportpaket erhalten | IPv4-Fragmente; IPv6 nur mit festem IPv6-Header `Next Header = 44`, einschließlich Atomic Fragments; 30 s TTL, 128 Datagramme, 128 Fragmente pro Datagramm, 4 MiB global |
| SMB-Klassifikation | SMBV1/SMBV23 mit getrennten App-/Detector-IDs und NETBIOS-Master; TCP/445, vollständige RFC-1002 Session Frames | Strenger als nDPI-Paket-Prefix-Heuristik; TCP/139 und direkt gehostete Frames fehlen |
| SMB1-NEGOTIATE-Lifecycle | SMB1 `0x72` wird konsumiert, nicht klassifiziert; spätere SMB1-Kommandos auch nach initialer SMB-Erkennung | Kein vollständiger SMB Session-/Command-State-Machine-Ersatz |
| SMB-Risiko | nDPI-4.6 `SMB_INSECURE_VERSION` für validierte SMB1-Nicht-NEGOTIATE-Nachrichten auf TCP/445 | Keine weiteren SMB-spezifischen Risiken |
| SMB-Risikoausgabe | nDPI-Risk-Bit, Netify-Risk-ID, Severity-/Scorepfad und bidirektionale Flow-Map | Dialect-, Signing-, Encryption-, NTLMSSP-, Share-/Pipe-Metadaten und SMB2/3-Extra-Packet-Analyse fehlen |
| DNS/UDP | Port 53, erfolgreiche strikte DNS-Wire-Validierung; DNS-Antworten und EDNS0-Flow-Limit | Keine beliebigen Ports; kein vollständiger nDPI-DNS-State-Machine-Ersatz |
| DNS/TCP | Port 53, zweibyte-Längenpräfix und begrenzte Stream-Reassembly | Definierte maximale Stream-/Framegröße; vollständige Extra-Packet-State-Machine fehlt |
| DNS-Risiken | RCODE ungleich null; obsolete Antwort-RR-Typen aus nDPI-4.6-Liste; UDP-Payload >512 oberhalb EDNS0-Limit; `DNS_FRAGMENTED` (nDPI Bit 37 / Netify-ID 5); `INVALID_CHARACTERS` aus erstem QNAME (nDPI Bit 39 / Netify-ID 15) | DGA, Domain-Reputation und weitere DNS-Risiken fehlen |
| DNS/IP-Fragmentierung | IPv4-Fragmente und IPv6 mit festem `Next Header = 44` bleiben nach Reassembly als nDPI-Risk-Metadatum erhalten; UDP/TCP sowie IPv6 Atomic Fragments setzen `DNS_FRAGMENTED` bei validiertem DNS | IPv6-Fragment-Header erst hinter anderen Extension Headers löst die nDPI-4.6-Regel nicht aus; ungültige/unvollständige Fragmente werden verworfen |
| DNS-Risk-Score | `DNS_FRAGMENTED`: Medium, 50 Gesamt / 25 Client / 25 Server; `INVALID_CHARACTERS`: High, 100 Gesamt / 90 Client / 10 Server; sofort in beiden Tuple-Richtungen | Nur Risiken mit validierter Paket-/Flow-Evidenz werden veröffentlicht |
| DNS-QNAME-Normalisierung | Erstes QNAME wie nDPI `ndpi_grab_dns_name()`; nicht druckbare Bytes -> `?` mit Risk, druckbare Nicht-Hostname-Zeichen -> `_` ohne Risk | Nur erster QNAME; komprimierter QNAME setzt dieses Risiko nicht |
| EDNS0 | UDP-Payload-Größe aus Antwort-OPT-Record wird am Flow gehalten | Keine vollständige RFC-6891-/EDNS-Optionsauswertung |
| HTTP/1.x-Struktur | Vollständige Headersektion vor Erkennung validiert; Status 100–509 | Kein HTTP/2-Frameparser, kein HTTP/3 |
| HTTP Request-Risiken | Numeric IPv4 Host, ausgewählte UA-/Crawler-/Bot-Regeln, verdächtige Header, PHP-/WebShell-/Dot-Path-Regeln | Nur validierte/reassemblierte HTTP/1.x-Nachrichten |
| HTTP Response-Risiken | Status 400–509; veraltetes Apache <2.4.0 und nginx <1.22.0 | Antwortseite wird nach Request-Klassifikation begrenzt verarbeitet und aktualisiert beide Tuple-Richtungen |
| SSH-Erkennung | RFC-4253-Identifikationszeile auf TCP/22 und TCP/830 | Keine vollständige SSH-Sessionmaschine; Serviceportauswahl bleibt begrenzt |
| SSH-Risiken | Versionsregeln für OpenSSH, Apache MINA SSHD, FileZilla, Paramiko und Dropbear sowie sechs obsolete Cipher aus Client-/Server-KEXINIT | Kein HASSH, keine Host-Key-Fingerprints, keine vollständige SSH-KEX-State-Machine |
| nDPI Risk-Bitmap | Teilmenge nDPI 4.6; Netify-Risk-ID-Mapping und Severity-/Client-/Server-Scores | Andere HTTP-, DNS-, SSH-, SMB-, TLS-, ASN-, DGA- und Reputation-Risiken fehlen |
| TLS/QUIC Metadaten | ClientHello/SNI, ausgewählte TLS-Fingerprints, QUIC Initial und DoQ-ALPN | Keine vollständige TLS-/QUIC-Sessionmaschine |
| Weitere Protokolle | Eigenständige Parser für die im README dokumentierte Teilmenge | Nicht implementierte Protokolle, vollständige Signaturen, Kategorien und Breeds fehlen |
| Netifyd Integration | Teilweise Registry-/Lifecycle-/DPI-map-/Aggregator-Kopplung | Vollständiges Plugin-, Capture-, Conntrack- und Eventmodell nicht portiert |

## Verifikation Go283

- DNS-Risiko-Unit-Tests mit und ohne Fragmentmarker für UDP und TCP: **PASS**.
- DNS-QNAME `INVALID_CHARACTERS`: Control-/High-Bit-Byte, druckbare Interpunktion,
  normaler Hostname und First-QNAME-Semantik: **PASS**.
- Bidirektionale DNS-Risk-Bitmap-/Netify-ID-/Score-Ausgabe `100/90/10`:
  **PASS**.
- Race-Tests der neuen DNS-QNAME-Parser- und Flow-Gruppen: **PASS**.
- IPv4- und IPv6-DNS/UDP-Fragment-Reassembly mit Risiko in beiden Flow-Richtungen:
  **PASS**.
- Fragmentiertes IPv4-DNS/TCP und IPv6 Atomic Fragment: **PASS**.
- IPv6 Fragment-Header hinter Destination Options löst das nDPI-4.6-Risiko
  nicht aus (Negativtest): **PASS**.
- Fragmentierte DNS-Antwort nach bereits abgeschlossener Query-Klassifikation,
  inklusive nachträglicher Risk-Bitmap-/Flow-Aktualisierung: **PASS**.
- Netify-Risk-ID `DNSFragmented` (5) und Score 50/25/25; kombinierter
  DNS-Fragmentierungs-/RCODE-Risk-Score 60/26/34: **PASS**.
- Fokussierte IP-Fragment-/DNS-/Native-DPI-/TLS-ALPN-/QUIC-Regressionsgruppe:
  **PASS**.
- Race-Tests für DNS-/IPv4-/IPv6-Fragmentpfade, fragmentierte Response-
  Updates und den IPv6-Extension-Negativfall: **PASS**.
- `go test ./... -run '^$'`, `go vet ./...`, `go build ./...` und
  `go mod verify`: **PASS**.
- OpenWrt-Rezeptvalidator und Legacy-/versionierter-/R7800-ARMv7-
  Build/Prepare/Compile-Mocks: **PASS** (keine IPK erzeugt).
- R7800-SDK-Orchestrierungsmock: **PASS** (kein echter SDK-Build).
- Statische CGO-freie Cross-Builds `linux/amd64`, `linux/arm64`,
  `linux/arm`/ARMv7 und `linux/mipsle`/softfloat: **PASS**.
- Vollständige `go test ./... -count=1`-Suite: **für Go283 nicht vollständig
  ausgeführt**. Der Go282-Gesamtlauf überschritt zuvor 300 Sekunden; die gesamte
  Suite bleibt ein offenes Abnahme-Gate.
- Echter OpenWrt-SDK-/IPK-Build, Routerinstallation und NSS/PPE-Hardwareabnahme:
  separate Abnahme-Gates.

## Ziel

Weiterer Ersatz von nDPI-/Netifyd-Verhalten in eigenständigem Go, nicht Linken
oder Wrappen der Originalbibliotheken. Jeder portierte Detektor soll einen
festgelegten Referenzstand, begrenzte Zustandsverwaltung, positive und
negative Wire-Tests sowie eine Verifikation der Flow-Metadaten erhalten.
