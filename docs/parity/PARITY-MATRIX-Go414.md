# DPI/Netify parity matrix – Go414

| Layer | Go414 behavior | Reference target | Remaining gap / verification |
|---|---|---|---|
| AF_PACKET admission | All TCP/UDP in all-port mode | nDPI/Netify capture feeds | Privileged router/live packet test remains open |
| TCP DPI candidates | Selected built-in Go dissectors and payload validators; alt ports in all-port mode | nDPI 6.0 dissector suite | Not all nDPI protocols, fragments or state machines are present |
| TLS SNI | Validated ClientHello on standard ports; validated handshake on alternate TCP ports in all-port mode | nDPI/Netify TLS metadata | ECH/hidden SNI cannot be inferred |
| Persisted SNI | Alt-port rows retained after reload only in all-port mode | Consistent capture-to-flow metadata | SNI reload and alt-port regression passed |
| QUIC | Authenticated Initial / ClientHello parsing | nDPI/Netify QUIC DPI | Not full nDPI fingerprint/risk/QUIC version feature parity |
| QUIC app host | Arbitrary UDP destination port in all-port mode can resolve validated SNI | Netify app correlation | Alt-port UDP 49152 regression passed |
| Facebook / social app names | Hostname/content rules and signature lookup where metadata is visible | Netify dynamic app catalog / nDPI content detection | No reliable label if ECH or unavailable signature evidence hides the app |
| Native nDPI | Independent Go implementation with selected historical ports | nDPI 6.0 | No full 1:1 port; protocol stacks, current fingerprints, risk engine and loadable dissectors missing |
| Netify app signatures | Parser for `app`/`dom`/`net`/`xfm`/`nsd` core; discovers documented community path | Netify Agent v5 app dataset | `nsd` not executed; live v5 `.dat` absent; current full compatibility unproven |
| Netify protocol IDs | Explicit protocol mapping table separate from app IDs | Netify compiled protocol catalog | New/revised catalog IDs need ongoing refresh; do not copy nDPI IDs into Netify namespace |
| Netify commercial signatures | Custom path can be configured | Commercial feeds require vendor entitlement | Not bundled or fetched |

## Verification summary

Passed: compile-only tests for all Go packages, targeted capture/DPI/SNI/QUIC/
signature regression group, `go build ./...`, `go vet ./...`. Not claimed: full
repository test suite, OpenWrt SDK/IPK, privileged live capture, router hardware,
or matching against a real Netify Agent v5 dataset.
