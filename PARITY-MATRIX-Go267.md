# PARITY-MATRIX-Go267

| Verhalten | Go267-Portierung | Nachweis / Grenze |
|---|---|---|
| DNS/SNI + V2Fly Domain App | Bestehender nativer Pfad | Bestehende DNS-/SNI-/Domain-Tests |
| JA3/JA4/JA3S/JA4S und QUIC v1/v2 | Bestehender nativer TLS-/QUIC-Pfad | RFC-/Referenz- und Retry-Tests aus Go258–Go265 |
| WireGuard | UDP handshake/transport message signatures | Typ-/Längen-/Reserved-/Padding-Tests |
| OpenVPN | UDP/TCP Control- und Data-Channel-Header | Ports 1194/1195, Opcodes 1–14, framing/Peer-State |
| STUN/TURN | Magic Cookie, Header, Message Length und TLV | Parser-/Negativtests, TURN Method Codes |
| SSH | SSH-2.0/1.99 Identification und Server-Pre-Banner | RFC 4253 bounded ASCII banner tests |
| DHCPv4/v6 | BOOTP cookie/message type and DHCPv6 option TLVs | DHCPv4/v6 Parser; BOOTP hlen 1–16 |
| NTP / CoAP | Version-/Mode- und CoAP-Headerprüfung | UDP/123 bzw. UDP/5683 |
| MQTT / RDP | MQTT Fixed Header/Remaining Length/CONNECT; TPKT/X.224 | TCP/1883 und TCP/3389 Parser-Tests |
| mDNS / LLMNR | Strikte DNS-Wire-Prüfung auf UDP/5353 bzw. 5355 | IPv4/IPv6 BPF und Parser-Negativtests |
| SSDP / UPnP | HTTP-artige Startzeile plus HOST/ST/NT/MAN/NTS | UDP/1900 Parser-Tests |
| SIP | Request-/Response-Zeile, Pflichtheader, CSeq und Content-Length | UDP/TCP 5060, kompakte Header- und CSeq-Tests |
| SNMP | SNMPv1/v2c/v3 BER-Nachrichten-/PDU-Hülle | UDP/161/162, BER-Längen- und Overflowtests; kein vollständiger MIB-Parser |
| TFTP | RRQ/WRQ, Optionen, dynamischer Server-TID und Client-TID | UDP/69 plus dynamisch gelernte Client-/Server-TIDs; gebundene DATA/ACK/ERROR/OACK-Pakete; max. 256 BPF-Ports mit JA-Trampolinen |
| Native DPI map | bounded, atomic tuple/app/expiry map and version token | Map publication, parse, reverse tuple, expiry and aggregator E2E |
| Map path | Writer/Reader teilen UCI-/Environment-Override | Config- und Capture-Regressionstests |
| Label priority | Netify/domain/DNS/SNI first; native protocol fallback before TLS-client fingerprint | Bestehende Priority-Tests |
| Conntrack counters | Unverändert | Keine Byte-/Packet-Counter-Änderung |
| nDPI integration | Architektur-Referenz only; no nDPI C code/library/signature tables | Notice-Datei; pure-Go/CGO-disabled build |
| Netify replacement | Netify bleibt optionale Vergleichsquelle | Reale Coverage-/FP-/FN-Messung offen |
| OpenWrt version | Go267 | Package recipe und build-mock scripts |

## Verifikation

- Native DPI-/TFTP-Testgruppe: PASS; Race Detector derselben Gruppe: PASS.
- Dynamische TFTP-Filtergrenze (256 Ports/128 Sessions), Ablehnung von 257
  Ports und maximale IPv4-/IPv6-BPF-Portliste: PASS.
- Paketweite Testkompilierung, `go vet`, `go build`, `go mod verify`: PASS.
- Statische Linux-Builds AMD64, ARM64, ARMv7/GOARM=7, MIPSLE/softfloat: PASS.
- OpenWrt-Rezept, beide Go-Toolchainlayouts, R7800-Paketmock und SDK-Helfermock: PASS.
- Shell-/LuCI-JavaScript-Syntax: PASS.
- Vollständige Laufzeittestsuite: offen/nicht als PASS ausgewiesen.
- Echter SDK/IPK-Build und Router-Hardwareabnahme: offen.

## Remaining acceptance gates

- Vollständiger Lauf `go test ./...`.
- Vollständiger Race-Lauf, soweit innerhalb der CI-Limits ausführbar.
- Echter OpenWrt SDK/IPK-Build.
- Installation und Service-Lifecycle-Test auf Router-Hardware.
- NSS/PPE-Hardware- und Traffic-Accounting-Validierung.
- Reale Netify-Vergleichsmessung (Coverage, False Positives, False Negatives),
  bevor Netifyd aus dem Standardbetrieb entfernt wird.

Full functional 1:1 parity remains the mandatory goal.
