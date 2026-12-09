# Go461 / Paket 1.2.1-r16 – Year-History-Host-Residuals

Current source: **Go461**, package version **1.2.1-r16**.

The Year history keeps all identities known to the bounded daily accumulator
(up to 1,024 applications, devices and destinations per partial-day bucket).
The Year chart ranks globally and displays Top 24. The selectable short-range Top-K stages 10/12/16/24 remain unchanged. Existing backend `(other)`
values remain aggregated because their original identities are unavailable.

Go460 also applies calendar-day retention and the same bucket/byte safety
ceilings when restoring and merging external persistence archives; expired archive
rows are compacted away on the next flush.

Go460 changes `hist_day_keep` from a record-count limit to local calendar-day
retention. Partial-day buckets remain separate with their original timestamps
so chart time coverage and gaps remain accurate. Independent runtime safety
ceilings are 9,999 closed bucket records and 32 MiB (plus at most one current snapshot in the RPC response); very frequent restarts or very
large buckets can reach these limits before the configured day window expires.
The LuCI Year loader reads up to 10,000 buckets.

The history file is not reset during upgrade. Existing `(other)` values are not
retroactively reversible.

Generic OpenWrt runtime dependencies and the feed-supported architecture matrix
are documented in `openwrt/DEPENDENCIES.md` and `openwrt/TARGETS.md`.


Go461 reconciles positive missing host bytes in legacy daily buckets: if the sum of
the saved `h` rows is below the bucket's top-level `in`/`out` counters, the Year
chart adds the residual to synthetic `(other)`. This does not reconstruct missing
host identities; it preserves the traffic volume in the chart. If the stored host
rows already exceed the bucket counters, no negative adjustment is applied.
