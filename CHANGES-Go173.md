# Go173 – BusyBox-ash signed 64-bit arithmetic for TC aggregates

Go173 closes an end-to-end arithmetic mismatch in `trafficchart-tc`.

## Root cause

The shell helper accumulates whole-link RX/TX bytes, packet counts, drop/ECN
counters, backlog, and the combined SQM rates with POSIX-shell arithmetic. On
the OpenWrt target, BusyBox `ash` evaluates these expressions as signed 64-bit
integers and wraps on overflow. Go172 accumulated the same values as `uint64`,
which produced different results once the signed range was exceeded.

A two-WAN raw-counter fixture with `INT64_MAX` on each device produced `-2`
in BusyBox `ash`, while Go172 returned `18446744073709551614`. The shell's
first output line is subsequently parsed by `trafficchart-agg` using
`/^[0-9]+$/`, so the negative value is treated as unavailable. The JSON
fragment still carries the signed negative `iface.rx_bytes` / `iface.tx_bytes`
value because `tc_build_frag()` inserts the shell variables directly.

## Ported behavior

- Whole-direction byte and packet sums now use signed 64-bit arithmetic.
- RX/TX drop, ECN, and backlog sums wrap independently, matching the separate
  shell accumulators. A negative field is unavailable to `tc_update()`, while
  other non-negative fields in the same direction remain valid.
- Combined `FOUND_UPLOAD` / `FOUND_DOWNLOAD` SQM values use signed 64-bit
  arithmetic. A negative configured aggregate is passed to the qdisc parser
  as zero because the original AWK fallback-rate rule only applies when
  `CFG + 0 > 0`.
- `TCFragmentIface` and `TCFragmentSQM` preserve the signed JSON values emitted
  by the shell, while `TCResult` continues exposing only non-negative
  counters accepted by the original AWK parser.

## Differential-test improvements

`TestTCSampleMatchesShippedTrafficchartTC` now executes the original helper
with BusyBox `ash` as well as BusyBox `awk`, rather than the host `/bin/sh`.
This matters because dash rejects some over-wide arithmetic operands while
BusyBox `ash` performs the target's signed-64-bit wraparound. PATH-based
`tc`, `ip`, `uci`, and `devlink` fixtures remain active.

New end-to-end cases cover:

- Two raw WANs whose RX/TX byte and packet totals wrap to `-2`.
- Two shaped WANs whose drop total wraps negative while ECN and backlog totals
  remain positive and independently usable.
- JSON `iface` values retaining the signed wrapped result while first-line
  counters become unavailable to the AWK consumer.

## Verification

- Complete `TestTCSampleMatchesShippedTrafficchartTC`: passed under BusyBox ash.
- Broad TC/resolver/history/Wi-Fi/reset/link/NSS-shaper test filter: passed.
- Same broad filter with `-race`: passed.
- Project-wide test compile (`go test -run '^$' ./...`): passed.
- Daemon package tests, `go vet ./...`, OpenWrt layout, and init-script syntax:
  passed.
- Static Linux builds amd64, arm64, and armv7: passed.
- The unrestricted `go test -p 1 ./... -count=1 -timeout=240s` command exceeded
  the outer execution time limit before the `internal/traffic` package
  completed; it is not reported as passed.
- Real OpenWrt / Qualcomm NSS / PPE / WLAN hardware validation remains open.

Go173 verifies the described TC aggregation arithmetic, not complete system-wide
functional 1:1 parity.
