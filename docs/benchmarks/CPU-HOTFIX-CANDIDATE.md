# Go405 CPU hotfix candidate (not accepted as a release)

This source archive is based on the supplied
`traffic-port-go-go405-abgenommen.zip` (Go405). It contains a narrowly scoped
CPU hotfix candidate for two avoidable operations in the packet path:

1. The dynamic UDP/TFTP BPF filter is no longer rebuilt after every packet;
   it is rebuilt only when TFTP-port membership actually changes. Periodic
   expiry cleanup remains in place.
2. The SNI metadata engine no longer parses the raw packet before checking
   TCP packets that are outside the TLS/SNI port set. The TLS port check uses
   a numeric map.

## Validation

Completed successfully:

- Targeted regression tests for dynamic TFTP ports, SNI port filtering,
  TLS/SNI filter path and DPI registry.
- `go vet ./internal/traffic ./cmd/trafficchartd`.
- Static Linux/ARMv7 build (`GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0`).

Not completed:

- `go test ./...` hit a time limit in the available environment; the complete
  test suite therefore cannot be counted as passed.
- No benchmark under identical network load on a Netgear R7800.
- No OpenWrt IPK build and no live router test.

**Important:** This archive is a candidate for testing, not an approved
Go406 release and not evidence that the complete Go port already uses less
CPU than the original architecture. Architectural differences (particularly
DPI integrated into Go versus the separate Netifyd path in the original
implementation) remain.
