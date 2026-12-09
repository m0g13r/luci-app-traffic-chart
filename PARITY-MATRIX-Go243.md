# Go243 – Live-Test-Abdeckung in isolierter User-/Network-Namespace

| Zuvor übersprungener Test | Go243-Ausführung | Ergebnis |
|---|---|---|
| `TestNSSQoSNativeKernelLive` | Reale NETLINK_NETFILTER-Transaktion mit Ersetzung und Rollback | PASS |
| `TestNSSQoSNativeDNSFibKernelLive` | DNS-FIB-Expression im echten Kernel angefordert | Einziger verbleibender Skip: Host-Kernel liefert `ENOENT` für `nft_fib` |
| `TestNSSQoSNativePacketPathLive` | Echte veth-Pakete über nftables; IPv4/IPv6, DSCP/ECN, Conntrack-Byte-Demotion und Egress | PASS |
| `TestNativeCaptureGenerationStopsOnShutdown` | Reale AF_PACKET-Sockets und sauberer Shutdown | PASS |
| `TestSendIPv6EchoProbeToLoopbackWhenRawSocketAvailable` | Echter ICMPv6-Raw-Socket und Loopback-Send | PASS |

## Testumgebung

`make test-isolated` erzeugt eine User- und Network-Namespace mit:

- UID-Abbildung `0:0:65536`
- GID-Abbildung `0:0:65536` bei erlaubtem `setgroups`
- `lo` explizit UP
- `TRAFFICCHART_LIVE_NFT_TEST=1`
- `TRAFFICCHART_LIVE_NFT_PACKET_TEST=1`

Die breite UID/GID-Abbildung ist außerdem notwendig, damit der
RPC-Domain-Groups-E2E-Test innerhalb der User-Namespace den Shell- und
Go-Prozess tatsächlich als `65534:65534` starten kann.

## Gesamtergebnis

`make -s 'TEST_ARGS=-json -timeout=6m' test-isolated`

- Exitcode: `0`
- `internal/traffic`: `113.310 s`
- PASS-Ereignisse: `2,636`
- explizite Skips: `1`
- FAIL-Ereignisse: `0`

Der verbleibende Skip ist eine echte Kernel-Feature-Grenze und keine
fehlende Capability oder nicht gesetzte Testoption. Für die
DNS-FIB-Kernelintegration muss `nft_fib` im Kernel verfügbar sein.
