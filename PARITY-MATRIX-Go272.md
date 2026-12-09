# PARITY-MATRIX-Go272

| Verhalten | Go272-Portierung | Nachweis / Grenze |
|---|---|---|
| DNS/SNI + V2Fly Domain App | Bestehender nativer Pfad | Bestehende DNS-/SNI-/Domain-Tests |
| JA3/JA4/JA3S/JA4S und QUIC v1/v2 | Bestehender nativer TLS-/QUIC-Pfad | RFC-/Referenz- und Retry-Tests aus Go258–Go269 |
| WireGuard / OpenVPN | UDP-Handshake-/Transport-Signaturen sowie TCP-Framing | Typ-/Längen-/Peer-State-Tests |
| STUN/TURN | Magic Cookie, Header, Message Length und TLV | Parser-/Negativtests |
| SSH | SSH-2.0/1.99 Identification und Server-Pre-Banner | RFC 4253 bounded ASCII banner tests |
| DHCPv4/v6 | BOOTP cookie/message type and DHCPv6 option TLVs | DHCPv4/v6 Parser; BOOTP hlen 1–16 |
| NTP / CoAP | Version-/Mode- und CoAP-Headerprüfung | UDP/123 bzw. UDP/5683 |
| MQTT / RDP | MQTT Fixed Header/Remaining Length/CONNECT; TPKT/X.224 | TCP/1883 und TCP/3389 Parser-Tests |
| mDNS / LLMNR | Strikte DNS-Wire-Prüfung | UDP/5353 bzw. UDP/5355; IPv4/IPv6 BPF |
| SSDP / UPnP | HTTP-artige Startzeile plus Pflichtheader | UDP/1900 Parser-Tests |
| SIP | Request-/Response-Zeile, Pflichtheader, CSeq und Content-Length | UDP/TCP 5060, kompakte Header- und CSeq-Tests |
| SNMP | SNMPv1/v2c/v3 BER-Nachrichten-/PDU-Hülle | UDP/161/162, BER-Längen- und Overflowtests; kein vollständiger MIB-Parser |
| TFTP | RRQ/WRQ, DATA/ACK/ERROR/OACK und dynamische TIDs | UDP/69 plus gebundene dynamische Client-/Server-TIDs; max. 256 BPF-Ports |
| HTTP | HTTP/1.x request/status + Header; HTTP/2 prior-knowledge preface | Bounded TCP reassembly; HTTP/1.1 Host-Validierung; kein HTTP/3 in diesem TCP-Pfad |
| FTP / SMTP / POP3 / IMAP | Steuerkommandos, Serverantworten und begrenzte CRLF-Zeilen | TCP/21/2121, 25/587/2525, 110 und 143 |
| SMB | SMB1/SMB2 header and optional NetBIOS session framing | TCP/139/445; no complete SMB semantic parser |
| LDAP / CLDAP | LDAPMessage BER, nicht-negative Message-ID, Operations-Tags und optionale Controls | TCP/UDP 389; bounded TCP reassembly; kein vollständiger Schema-/Filter-/Bind-Parser |
| RADIUS | Code, deklarierte Paketlänge mit RFC-Padding und Attribut-TLV-Framing | UDP/1812/1813 und Legacy UDP/1645/1646; keine TLS-/DTLS-/TCP- oder vollständige Attributsemantik |
| MySQL | Paketlänge, Sequence-ID, Protocol-10 Greeting und HandshakeResponse41-Hülle | TCP/3306; kein vollständiger Command-/Auth-Plugin-/TLS-Parser |
| PostgreSQL | Protocol-3.0 Startup, SSL-/GSSENC-/CancelRequest, Query- und ausgewählte Backend-Frames | TCP/5432; kein SQL- oder vollständiger Frontend-/Backend-Parser |
| Redis | Bekannte RESP-Clientkommandos; begrenzte RESP2-/RESP3-Serverantworten inkl. Maps, Sets, Pushes, Attribute, streamed strings und streamed Arrays/Maps/Sets; vollständige Sequenzvalidierung für Client- und Server-Pipelines | TCP/6379; keine vollständige Befehls-/Schlüsselsemantik; max. 4096 Bytes, 8 Ebenen und begrenztes Element-/Framebudget; gestreamte Pushes nicht definiert |
| TCP reassembly | Bounded per-flow candidate streams | Max. 512 streams, 4096 bytes each, short TTL |
| IPv4/IPv6 capture | BPF admits protocol candidate ports only | Positive candidates and unrelated-port rejection tests |
| Native DPI map | bounded, atomic tuple/app/expiry map and version token | Map publication, parse, reverse tuple, expiry and aggregator E2E |
| Map path | Writer/Reader share UCI-/Environment-Override | Config- und Capture-Regressionstests |
| Label priority | Netify/domain/DNS/SNI first; native protocol fallback before TLS-client fingerprint | Existing priority tests |
| Conntrack counters | Unverändert | Keine Byte-/Packet-Counter-Änderung |
| nDPI integration | Architektur-Referenz only; no nDPI C code/library/signature tables | Notice-Dateien; pure-Go/CGO-disabled build |
| Netify replacement | Netify remains optional comparison source | Real coverage-/FP-/FN-Messung offen |
| OpenWrt version | Go272 | Package recipe and build-mock scripts |

## Verifikation

- Redis-/Datenbank-Parsergruppe einschließlich MySQL/PostgreSQL/Redis,
  RESP2/RESP3-Stream-Frames, Pipelines und positiver/negativer Framing-
  Regressionen: PASS.
- Client-Pipeline-Kommandos und vollständige Server-Pipeline-Antworten werden
  vollständig validiert; ungültige Restbytes werden abgelehnt: PASS.
- Bidirektionale Redis-DPI, segmentierte RESP3-Antwort-Reassembly und
  Rückkanal-Lookup gegen den Client-Conntrack-Tupel: PASS.
- Gezielte native-DPI-/Capture-BPF-Gruppe (`go test ./internal/traffic
  -run 'TestNativeDPI|TestNativeCaptureBPF' -count=1`): PASS.
- Dieselbe gezielte native-DPI-/Capture-BPF-Gruppe mit `-race`: PASS.
- Testkompilierung aller Pakete (`go test ./... -run '^$' -count=1`): PASS.
- `go vet ./...`, `go build ./...` und `go mod verify`: PASS.
- Statische Linux-Cross-Builds AMD64, ARM64, ARMv7 (`GOARM=7`) und
  MIPSLE (`GOMIPS=softfloat`): PASS; erzeugte Binaries sind statisch gelinkt.
- OpenWrt-Rezept-/Layoutprüfung, Legacy-/versionierter-Go-Build-Mock,
  R7800-ARMv7 Build/Prepare + Build/Compile-Mock und R7800-SDK-Helfermock:
  PASS; die Mocks erzeugen kein echtes IPK.
- Shell-Syntax aller Projekt-`.sh`-Skripte, LuCI-JavaScript-Syntax und
  `gofmt`-Prüfung der geänderten Go-Dateien: PASS.
- Vollständiger Lauf `go test ./... -count=1`: nach 300 Sekunden abgebrochen;
  `cmd/trafficchartd` meldete PASS, die vollständige `internal/traffic`-Suite
  wurde nicht abgeschlossen und wird ausdrücklich nicht als bestanden gewertet.
- Echter OpenWrt-SDK/IPK-Build, Routerinstallation, Service-Lifecycle und
  NSS/PPE-Hardwareabnahme bleiben offen.

## Remaining acceptance gates

- Vollständiger, unbegrenzter Lauf `go test ./...` (der 300-s-Run in dieser Umgebung wurde nicht abgeschlossen).
- Vollständiger Race-Lauf der gesamten Suite, soweit innerhalb der CI-Limits ausführbar.
- Echter OpenWrt SDK/IPK-Build.
- Installation und Service-Lifecycle-Test auf Router-Hardware.
- NSS/PPE-Hardware- und Traffic-Accounting-Validierung.
- Reale Netify-Vergleichsmessung (Coverage, False Positives, False Negatives),
  bevor Netifyd aus dem Standardbetrieb entfernt wird.
- Weitere native DPI-Protokollfamilien und reale Abdeckung gegen die
  Vergleichsquelle.

RESP3 framing reference: https://redis.io/docs/latest/develop/reference/protocol-spec/

Full functional 1:1 parity remains the mandatory goal.
