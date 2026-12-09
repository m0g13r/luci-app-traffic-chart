# Configuration audit fixes

This update corrects the four configuration mismatches found in the Go446 source tree. It does not change application/package version metadata.

## Changes

- Removed the retired `dpi_risks` option from the shipped `openwrt/trafficchart.config` template. The option had no runtime implementation; generated defaults already omitted it.
- Restricted `/etc/trafficchart-data` history targets to daily history in LuCI. The table now rejects enabled 5-minute/hourly tiers on internal flash. Migration of the legacy `persist_dir` option selects daily-only automatically; already-saved LuCI rows are normalized too. The Go backend already enforced this rule.
- Replaced character-class-only IP checks for `dns_resolvers` and `rdns_server` with semantic IPv4/IPv6 literal validation. The Go config loader now filters malformed `dns_resolvers` tokens and logs each rejected token.
- Removed the retired `dpi_risks` key from the default UCI template and from the next saved LuCI config when an old value is still present.
- Made the LuCI `host_max` minimum 20, matching the Go backend clamp. Its help text now documents the minimum.
- Added regression checks for the four findings and a LuCI/runtime wiring inventory. The inventory covers all 51 LuCI option keys and all 32 default UCI keys.

## Validation performed

Passed:

- Focused Go regression tests for UCI loading, DNS resolver filtering/lookup, `host_max` runtime enforcement, retired-option removal, and flash history tiers.
- `go test ./... -run '^$'` (all Go packages compile).
- `go vet ./...`.
- Node history-year regression test.
- Node config-validation and LuCI/runtime wiring test.
- OpenWrt package/dependency verification.
- Compilation of all 17 translation catalogs.
- Go daemon build.
- ZIP integrity check.

Not certified:

- A complete `go test ./... -count=1` run was attempted but did not finish within 300 seconds. The complete suite is therefore not marked as passed.

## Version metadata

- `VERSION`: `1.2.1`
- `PKG_VERSION`: `1.2.1`
- `PKG_RELEASE`: `1`
- Package version: `1.2.1-r1`
