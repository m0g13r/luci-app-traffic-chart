# PARITY-MATRIX-Go269

| Verhalten | Go269-Portierung | Nachweis / Grenze |
|---|---|---|
| DNS/SNI + V2Fly Domain App | Bestehender nativer Pfad | Bestehende DNS-/SNI-/Domain-Tests |
| JA3/JA4/JA3S/JA4S und QUIC v1/v2 | Bestehender nativer TLS-/QUIC-Pfad | RFC-/Referenz- und Retry-Tests aus Go258–Go265 |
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
| FTP | FTP control commands and server replies | Bounded CRLF line parser on TCP/21/2121; no data-channel inference |
| SMTP | SMTP commands and server replies | Bounded CRLF line parser on TCP/25/587/2525 |
| POP3 | POP3 commands and server replies | Bounded CRLF line parser on TCP/110 |
| IMAP | Greeting, tagged commands/replies and untagged responses | Bounded CRLF line parser on TCP/143 |
| SMB | SMB1/SMB2 header and optional NetBIOS session framing | TCP/139/445; no complete SMB semantic parser |
| LDAP / CLDAP | LDAPMessage BER, non-negative message ID, recognized operation tags and optional controls | TCP/UDP 389; bounded TCP reassembly; no complete schema/filter/bind semantic parser |
| RADIUS | Code, declared packet length with RFC padding handling and complete attribute-TLV framing | UDP/1812/1813 and legacy UDP/1645/1646; no TLS/DTLS/TCP or full attribute semantics |
| TCP reassembly | Bounded per-flow candidate streams | Max. 512 streams, 4096 bytes each, short TTL |
| IPv4/IPv6 capture | BPF admits protocol candidate ports only | Positive candidates and unrelated-port rejection tests |
| Native DPI map | bounded, atomic tuple/app/expiry map and version token | Map publication, parse, reverse tuple, expiry and aggregator E2E |
| Map path | Writer/Reader share UCI-/Environment-Override | Config- and Capture-Regressionstests |
| Label priority | Netify/domain/DNS/SNI first; native protocol fallback before TLS-client fingerprint | Existing priority tests |
| Conntrack counters | Unverändert | Keine Byte-/Packet-Counter-Änderung |
| nDPI integration | Architektur-Referenz only; no nDPI C code/library/signature tables | Notice-Dateien; pure-Go/CGO-disabled build |
| Netify replacement | Netify remains optional comparison source | Real coverage-/FP-/FN-Messung offen |
| OpenWrt version | Go269 | Package recipe and build-mock scripts |

## Verifikation

- Gesamte gezielte native-DPI-/Capture-BPF-Testgruppe und derselbe Lauf
  mit `-race`: PASS.
- Testkompilierung aller Pakete (`go test ./... -run '^$'`),
  `go vet ./...`, `go build ./...` und `go mod verify`: PASS.
- Statische Linux-Cross-Builds AMD64, ARM64, ARMv7 (`GOARM=7`) und
  MIPSLE (`GOMIPS=softfloat`): PASS.
- OpenWrt-Rezept-/Layoutprüfung, Legacy-/versionierter-Go-Build-Mock,
  R7800-ARMv7 Build/Prepare + Build/Compile-Mock und R7800-SDK-Helfermock:
  PASS; es wurde kein echtes IPK gebaut.
- Vollständige Laufzeittestsuite, echter OpenWrt SDK/IPK-Build sowie
  Installation, Service-Lifecycle und NSS/PPE-Hardwareabnahme: offen.

## Remaining acceptance gates

- Vollständiger Lauf `go test ./...`.
- Vollständiger Race-Lauf, soweit innerhalb der CI-Limits ausführbar.
- Echter OpenWrt SDK/IPK-Build.
- Installation und Service-Lifecycle-Test auf Router-Hardware.
- NSS/PPE-Hardware- und Traffic-Accounting-Validierung.
- Reale Netify-Vergleichsmessung (Coverage, False Positives, False Negatives),
  bevor Netifyd aus dem Standardbetrieb entfernt wird.
- Weitere native DPI-Protokollfamilien und reale Abdeckung gegen die
  Vergleichsquelle.

Full functional 1:1 parity remains the mandatory goal.
