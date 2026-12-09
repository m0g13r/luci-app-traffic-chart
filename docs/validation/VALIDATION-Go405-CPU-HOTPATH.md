# Validation – Go405 CPU hot-path follow-up v2

As of: 2026-12-03

| Check | Result |
|---|---|
| `go build ./...` | Passed |
| `go vet ./...` | Passed |
| `go test ./... -run '^$' -count=1` | Passed; test code in all packages compiles |
| `go test ./internal/traffic -run '^TestNativeDPI' -count=1` | Passed |
| DNS tests `^TestDNS` | Passed |
| SNI tests `^TestSNI` | Passed |
| TLS tests `^TestNDPITLS` | Passed |
| GTP, CaptureMetadataStore and DPIEngineRegistry test groups | Passed |
| New endpoint-comparator/flow-key regression tests | Passed |
| Static ARMv7 cross-build with hardened libinjection dependency | Passed |
| Complete `go test ./internal/traffic -count=1` run | Not completed; time limit exceeded |
| OpenWrt SDK/IPK build | Not performed |
| Live AF_PACKET/R7800 CPU A/B measurement | Outstanding |

## Binary

`trafficchartd-go405-cpu-followup-v2-armv7`

SHA-256: `60b52b72ee20c38bcb51dc6ef9cf9866d954e6c896c7b0a29033b289a717c205`

## Interpretation

The corrected microbenchmarks cover already-classified active flows. The v2
change removes IPv6 address formatting from the internal endpoint comparator.
In the measured `nativeDPIReader.processPacket` case, runtime falls by about
89% for IPv4 and about 98% for IPv6 compared with the previous CPU hot-path
candidate; heap allocations are zero. These values do not measure total CPU
utilization on the Netgear R7800. A before/after run on the target device is
required for that.
