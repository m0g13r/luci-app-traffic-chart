# Traffic Chart Go backend – current source Go442

Go442 adds a focused benchmark for the conntrack cache's double-generation
retention policy. It compares normal reuse of the active and spare generations
with an experimental policy that discards the spare generation after every
commit. On 5,000 stable entries the experimental policy reduces measured
slice/arena capacity by 35.6%, but increases steady-state dump time by about
2.67x and allocation volume from about 1.57 KiB to 5.09 MB per operation.

The experiment is intentionally not used in production. The existing
transactional double-buffer path remains unchanged because it preserves the
last complete generation on a failed dump and avoids recurring large
allocations for stable snapshots. `retained-array-B` excludes private Go map
bucket storage and is not process RSS or router RAM.

The public `Flow` contract, parsing, NAT/reply semantics, DPI rules and
persisted formats are unchanged. `VERSION` and the OpenWrt package recipe are
aligned at Go442. No real R7800 SDK/IPK build or router live test is claimed.
See `../CHANGES-Go442.md`, `../ABNAHME-Go442.md`,
`../BENCHMARK-Go442-DOUBLE-CACHE.md` and `../INSTALL-Go442-DOUBLE-CACHE.md`.

The full Go442 test run completed with 4,559 PASS, 6 SKIP and 0 FAIL;
`go build` and `go vet` also passed. See the Go442 benchmark and acceptance
report in the repository root.
