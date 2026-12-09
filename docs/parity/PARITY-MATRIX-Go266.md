# PARITY-MATRIX-Go266

| Verhalten | Go266-Portierung | Nachweis / Grenze |
|---|---|---|
| DNS/SNI + V2Fly Domain App | Bestehender nativer Pfad | Vorhandene DNS-/SNI-/Domain-Tests |
| JA3/JA4/JA3S/JA4S und QUIC v1/v2 | Bestehender nativer TLS-/QUIC-Pfad | RFC-/Referenz- und Retry-Tests aus Go258–Go265 |
| WireGuard | UDP handshake/transport message signatures | Typ-/Längen-/Reserved-/Padding-Tests; default UDP/51820 + valide Handshakeformen |
| OpenVPN | UDP/TCP Control- und Data-Channel-Header | Ports 1194/1195, Opcodes 1–14, UDP/TCP framing und Peer-State |
| STUN/TURN | Magic Cookie, Header, Message Length und TLV | RFC 8489 Parser-/Negativtests; TURN Method Codes |
| SSH | SSH-2.0/1.99 identification and server pre-banner | RFC 4253 bounded ASCII banner tests; TCP/22,830 |
| DHCPv4/v6 | BOOTP cookie/message type and DHCPv6 option TLVs | DHCPv4/v6 parser and IPv4/IPv6 candidate BPF tests |
| NTP | 48-byte header, version/mode | Version-/Mode-/length tests; UDP/123 |
| CoAP | Version/type/token/marker structure | Version/token tests; UDP/5683 |
| MQTT | Fixed header, flags, variable Remaining Length and CONNECT/CONNACK/PUBLISH validation | TCP/1883 parser tests |
| RDP | TPKT + X.224 connection request/confirm/data | TCP/3389 length/code tests |
| Native DPI map | bounded, atomic tuple/app/expiry map and version token | Map publication, parse, reverse tuple, expiry and aggregator E2E tests |
| Label priority | Netify/domain/DNS/SNI first; native protocol fallback before TLS-client fingerprint | Existing priority tests plus native DPI concrete-domain-priority test |
| Conntrack counters | Unchanged | No byte-/packet-counter code modified |
| nDPI integration | Architecture reference only; no nDPI C code/library/signature tables | Notice file; pure-Go/CGO-disabled build remains |
| Netify replacement | Netify remains optional comparison source | Empirical coverage / FP/FN comparison still open |
| OpenWrt version | Go266 | Package recipe and build-mock scripts bumped |

## Remaining acceptance gates

- Complete `go test ./...` runtime suite.
- Complete project-wide race suite where runtime permits.
- Real OpenWrt SDK/IPK build.
- Installation and service lifecycle test on router hardware.
- NSS/PPE hardware and traffic-accounting validation.
- Real-traffic Netify comparison (coverage, false positives, false negatives)
  before Netifyd is removed.

Full functional 1:1 parity remains the mandatory goal.
