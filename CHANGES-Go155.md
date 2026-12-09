# Go155 – family-accurate IPv4-mapped IPv6 host classification

Go155 closes a further IPv4-mapped IPv6 mismatch found by direct comparison
with the unmodified `trafficchart-agg` BusyBox-AWK functions.

## Behavior corrected

- `islocal_raw()` treats an IPv4-mapped IPv6 value as the expanded 128-bit
  IPv6 string from conntrack. It does not apply the embedded IPv4 RFC1918,
  loopback, link-local, or multicast prefix rules. Go's `netip` predicates
  classify mapped addresses by their embedded IPv4 value, so Go now skips
  those predicates for `Is4In6()` addresses while retaining exact mapped
  host/GUA and explicitly configured prefix matching.
- `nonhost()` selects its IPv6 text rules whenever a colon is present. A
  mapped address therefore is not discarded merely because its embedded
  IPv4 address is loopback, link-local, multicast, or unspecified. Go now
  preserves this behavior.
- `rtr[]`, `hmac[]`, and `amac[]` are family-qualified exact keys. Mapped
  IPv6 no longer aliases a matching IPv4 router or host key.
- Host inventory refresh, router snapshots, MAC lookup, unresolved-v6
  bookkeeping, and resolved-device reconciliation keep the mapped 128-bit
  key emitted by `trafficchart-hosts` and used by conntrack.
- Unknown IPv6 device keys use the fully expanded `%pI6` form used by the
  original procfs parser, rather than `netip.Addr.String()` compression or a
  dotted IPv4 tail for mapped values.
- Configured router IPs are stored without `Unmap()`, preserving their
  explicit address family.

## Differential/regression coverage

- `TestMappedIPv6LocalAndNonHostClassificationMatchesBusyBoxAWK` extracts
  `islocal_raw()` and `nonhost()` from the shipped original and compares five
  mapped edge classes, including IPv4 loopback, link-local, multicast,
  RFC1918, and unspecified addresses. It also checks exact IPv4-vs-mapped
  `hmac`/`amac`/`rtr` key separation, and positive matches for exact mapped
  `hmac` and `amac` keys.
- `TestUnresolvedIPv6DeviceKeyUsesExpandedProcfsAddressLikeBusyBoxAWK`
  compares the original `dev_key()` with Go for native and mapped IPv6
  addresses with no known MAC.
- `TestHostsIPv4MappedAddressesMatchShippedHelper` compares helper output
  and the daemon's accepted host/router inventory while retaining mapped
  IPv6 keys.
- `TestParseConntrackDumpPreservesIPv4MappedIPv6TupleFamily` now seeds the
  host identity with the full mapped key, not its embedded IPv4 key.
- `TestLoadConfigPreservesIPv4MappedRouterAddressFamily` verifies that an
  explicitly configured mapped router address is not collapsed to IPv4.

## Verification

Passed on the Go155 source tree:

- `go test -p 1 ./... -count=1 -timeout=40s`
- focused mapped-IPv6 tests and BusyBox-AWK differentials
- focused `-race` tests for classification, host inventory, conntrack and
  mapped flow identity
- `go vet ./...`
- `gofmt` check
- `make verify-layout`
- BusyBox `ash -n` over the shipped OpenWrt and original shell scripts

The complete `internal/traffic` package also passed independently. No
compiled binaries, cross-builds, build directories, or generated artifacts
are included in the Go155 archive.

## Remaining parity gates

This closes the listed mapped-IPv6 classification and host-key mismatches; it
does not certify total functional 1:1 parity. Full external aggregator
reference seeds and real OpenWrt/Qualcomm NSS hardware tests remain open.
