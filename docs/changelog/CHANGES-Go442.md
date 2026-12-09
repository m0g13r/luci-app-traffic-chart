# Go442 – measuring conntrack double generations

Go442 investigates whether the two conntrack cache generations can be reduced
during a complete dump or while idle without disproportionate cost.

`BenchmarkConntrackSnapshotStableCacheRetention` was added for this purpose.
With 5,000 stable entries, the benchmark compares normal reuse of both
generations with an experimental variant that discards the unused spare cache
after each successful commit.

Result: discarding the spare cache reduces measured slice/arena capacity
retained after commit from 3,751,280 to 2,416,184 bytes (−35.6%). However,
average dump runtime increases from about 5.67 ms to about 15.13 ms (about
2.67×), and data allocated per operation rises from about 1.57 KiB to about
5.09 MB. Allocation count rises from 11 to 31 per operation.

Based on this measurement, the experimental discard strategy is not included
in the production path. The existing double-buffer strategy remains: it
preserves the last fully committed generation while a new dump is being built
and avoids reallocating large maps, slices and payload arenas for stable
snapshots. Existing rollback tests remain part of the full suite.

The `retained-array-B` metric counts the slice backing arrays and canonical
payload-block capacities exactly. It explicitly excludes Go map buckets,
because their size is not a stable public Go runtime metric. It is also not a
measurement of process RSS or router RAM. The benchmark uses linux/amd64,
Go 1.23.2 and an Intel Xeon Platinum 8370C.

No production functions, public `Flow` fields, conntrack parsing/NAT/reply
semantics, DPI rules or persisted formats were changed. `VERSION` and the
OpenWrt package version are aligned to Go442.
