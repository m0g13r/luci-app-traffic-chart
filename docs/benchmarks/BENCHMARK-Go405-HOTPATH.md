# Go405 – CPU hot-path benchmarks: already-classified active flows

As of: 2026-12-03

## Measurement method

- CPU: AMD EPYC 9V74, x86-64
- Go: `go1.23.2 linux/amd64`
- Three repetitions per benchmark, each with `-benchtime=300ms`; the table
  reports the median.
- 256 distinct flow tuples per test.
- All flows are classified as `HTTPS` and marked `detectionComplete` before
  the timer starts.
- DPI-map entries, flow states, directional cache keys and refresh timestamps
  are prepared before timing.
- Four cases: TCP/UDP and IPv4/IPv6.
- `-benchmem` measures heap bytes and heap allocations per packet.

This compares the steady-state packet path for already-recognized connections.
The measurement includes neither socket/capture costs nor the complete
`trafficchartd` process, and it is not a router CPU benchmark.

## Results – complete hot-path change

The baseline is the previous CPU hot-path candidate before the completed-flow
optimizations. The current version includes lazy SNI-key creation, cached
DPI-map tuples, rate-limited DPI-map refresh, and binary endpoint canonicalization
with `netip.Addr.Compare`.

| Already-classified flow | Before | Current | Runtime change | Allocations before → current | Bytes before → current |
|---|---:|---:|---:|---:|---:|
| IPv4 TCP | 658.7 ns | 72.02 ns | −89.1% | 10 → 0 | 176 B → 0 B |
| IPv4 UDP | 685.0 ns | 71.06 ns | −89.6% | 10 → 0 | 176 B → 0 B |
| IPv6 TCP | 3,313 ns | 77.68 ns | −97.7% | 50 → 0 | 1,000 B → 0 B |
| IPv6 UDP | 3,202 ns | 75.95 ns | −97.6% | 50 → 0 | 1,000 B → 0 B |

Compared with the immediately preceding follow-up (median 134.3/136.2/307.1/
341.1 ns), the additional v2 step reduces measured runtime by a further
46.4% / 47.8% / 74.7% / 77.7%.

These values describe only `nativeDPIReader.processPacket` in a microbenchmark.
They are **not** a statement about total CPU load on the R7800.

## Additional changes in v2

The bidirectional flow key and direction detection previously sorted endpoints
using formatted address/port strings. The code used stack buffers and avoided
heap allocations, but still formatted IPv6 addresses for every packet. The CPU
profile identified `net/netip.Addr.appendTo6` as the largest individual
contributor and `compareNativeDPIEndpoints` as accounting for around 69% of
cumulative time in the previous profile.

The internal comparator now uses `netip.Addr.Compare` and numeric port
comparisons. It no longer needs string formatting. The resulting 0/1 ordering
change applies only to internal canonicalization of bidirectional flow keys
and direction slots; both directions are still collected. External DPI/GTP
tuples continue to be published in the existing text format using the original
addresses and ports.

The current profile no longer contains an `Addr.AppendTo`/`appendTo6` hotspot.
The remaining cost is mainly the flow-state map lookup and map-key hashing/
comparison.

## Reproduction

From the `go/` directory, after the preparation step for the bundled,
checksum-verified libinjection dependency:

```sh
go test ./internal/traffic -run '^$' \
  -bench '^(BenchmarkNativeDPICompletedHTTPSv[46](TCP|UDP)|BenchmarkNativeDPIDetectionFlowKey|BenchmarkNativeDPITCPDirection)$' \
  -benchmem -benchtime=300ms -count=3
```

Benchmark source: `internal/traffic/cpu_followup_benchmark_test.go`.
Raw data: `BENCHMARK-RAW-Go405-COMPLETED-FLOWS.txt`.
CPU profile (x86-64 development machine): `BENCHMARK-PROFILE-Go405-HOTPATH-V2.txt`.

## Additional packet-path changes

1. SNI TCP-map addresses are no longer formatted unconditionally for every
   payload packet on the `detectionComplete` path. The stream key is calculated
   only when SMB, HTTP/IPP or DNS/TCP actually needs to check an existing stream.
2. Directional text keys for `dpi.map` are cached in the flow state after
   classification. The existing external text format remains unchanged.
3. DPI-map updates are limited to at most once every five seconds per flow
   direction. The TTL is still refreshed; the existing dirty/persistence logic
   in `recordWithRisk` is unchanged.
4. The internal flow key uses `netip.Addr` values instead of formatted strings.
   Canonical endpoint ordering now uses `Addr.Compare` and numeric ports; key
   string formatting is removed from the packet path.

## Functionality and limitations

- The BPF filter, capture registration, DPI detection rules, protocol budgets,
  and external `dpi.map`/`gtp.map` formats were not changed.
- No additional runtime statistics or capture logging were added.
- Lazy stream lookup remains enabled for SMB, HTTP/IPP and DNS/TCP when the
  respective parser needs an existing stream.
- The complete `go test ./internal/traffic -count=1` run did not finish; a full
  package run exceeded the time limit. It is not claimed as passed.
- An OpenWrt SDK/IPK build and a live CPU A/B measurement on the Netgear R7800
  remain outstanding.
