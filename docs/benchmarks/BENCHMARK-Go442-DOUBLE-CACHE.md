# Go442 – Conntrack cache-retention benchmark

## Setup

- Linux/amd64, Go 1.23.2
- Intel Xeon Platinum 8370C @ 2.80 GHz
- `GOMAXPROCS=4`
- 5,000 stable conntrack entries
- `go test -run '^$' -bench '^BenchmarkConntrackSnapshotStableCacheRetention$' -benchtime=500ms -count=3 -benchmem ./internal/traffic`

## Raw values

| Variant | Runtime | B/op | allocs/op | retained-array-B |
|---|---:|---:|---:|---:|
| Double generation (1) | 5.193 ms | 1,562 | 11 | 3,751,280 |
| Double generation (2) | 5.798 ms | 1,596 | 11 | 3,751,280 |
| Double generation (3) | 6.034 ms | 1,550 | 11 | 3,751,280 |
| Discard spare (1) | 15.303 ms | 5,088,229 | 31 | 2,416,184 |
| Discard spare (2) | 13.519 ms | 5,088,138 | 31 | 2,416,184 |
| Discard spare (3) | 16.577 ms | 5,088,163 | 31 | 2,416,184 |

## Analysis

The experimental variant reduces the slice/arena capacity retained after a
commit by 1,335,096 bytes, or about 35.6%. However, average dump runtime rises
from about 5.67 ms to 15.13 ms (about 2.67×). Allocated data per operation
rises from about 1.57 KiB to 5.09 MB; allocation count rises from 11 to 31.

The saving applies only to idle backing storage measured by this benchmark.
While a dump is being built, the old active generation and the new staging
generation are both required for transaction safety. The metric excludes map
buckets because Go does not expose their internal memory through a stable
public API. These results are not an RSS or router-RAM measurement.

**Decision:** no production-path change. In this stable 5,000-entry scenario,
the idle slice-memory saving does not justify the additional allocations and
runtime cost.
