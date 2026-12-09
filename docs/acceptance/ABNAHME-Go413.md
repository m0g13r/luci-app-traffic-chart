# Go413 – Acceptance status

**Status: CPU test candidate; not a fully hardware-qualified release.**

Go413 extends the existing capture/DPI optimization baseline with a conntrack
snapshot cache and flow-buffer reuse.

## Reproducible local results

- 1,000 stable synthetic conntrack entries: 2.30 ms → 0.61 ms per snapshot.
- Allocations: 1,004 → 7.
- Allocated memory: 550,775 B → 508 B.
- `go build ./...`, `go vet ./...`, targeted conntrack/ownership tests,
  ARMv7 cross-build, and OpenWrt package/dependency verifiers: passed.

Benchmarks were measured on an Intel Xeon Platinum 8573C under Linux. They do
not predict total CPU consumption on the R7800.

## Still outstanding

- Complete Go413 test suite (the full run in `internal/traffic` was stopped by
a time limit before a final status could be recorded).
- A real OpenWrt SDK/IPK build.
- A live test on the Netgear R7800, including AF_PACKET, ctnetlink, NSS/QoS,
  packet loss, temperature and CPU utilization.

The ARMv7 binary is located at `bin/trafficchartd-go413-armv7`.
