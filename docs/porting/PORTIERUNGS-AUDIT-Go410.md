# Go410 porting audit

## Scope

Go410 corrects only the Netify protocol names resolved from `protocol_id` for
soft-dissector metadata and Netify flow events. The previous static fallback
table contained many incorrect mappings (including Postgres for ID 114, MySQL
for ID 115 and Riot Games for ID 226). These names could corrupt UI metadata.

The new table contains only IDs present in the published protocol catalog and
not already present in `netifyProtocolInfoByID`. IDs found neither in the
registry nor in the catalog are no longer assigned an unsupported name.

## Controlled paths

- `netifySoftProtocolDisplayName`: native registry first, then verified catalog
  fallback, otherwise empty.
- `labelengine.go`: protocol and master-protocol names from soft-dissector
  metadata use the same resolver.
- `netify_flow_event.go`: Netify flow events use the same display-name resolver
  when the flow does not already contain a resolved DPI label.
- `ndpi_compat.go`: nDPI XDMCP remains the internal detector; Netify ID 15 is
  displayed as `X-Windows Display`; the legacy policy alias remains available.

## New tests

- `TestGo410SoftProtocolDisplayNamesMatchPublishedCatalog`
- `TestGo410UnknownOrUnlistedIDsAreNotAssignedLegacyNames`
- `TestGo410FallbackDoesNotShadowNativeRegistry`
- `TestGo410XWindowsDisplayCatalogLabelAndLegacyAlias`
- The existing soft-dissector test now verifies that ID 225 is not assigned the
  fictitious name `EPICGAMES`.

## Previous Go409 complete suite

After the BusyBox parity correction, `go test ./... -count=1` completed with
exit code 0:

- `cmd/trafficchartd`: passed
- `internal/traffic`: passed, about 171 seconds
- `internal/traffic/libinjection`: passed

The host test for the CR field-separator difference accounts for BusyBox
1.37.0; the OpenWrt 24.10 target contract for BusyBox 1.36.1 is additionally
checked with a fixed Go regression test. The complete Go410 test suite after
integrating the catalog corrections also completed with exit code 0:

- `cmd/trafficchartd`: passed
- `internal/traffic`: passed, 196.353 seconds
- `internal/traffic/libinjection`: passed

Additional Go410 checks:

- `go build ./...`: passed
- `go vet ./...`: passed
- `CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build ./cmd/trafficchartd`:
  passed; output is a statically linked 32-bit ARM EABI5 binary
- `go/scripts/verify-openwrt-package.sh`: passed
- `go/scripts/verify-openwrt-dependencies.sh`: passed

## Still outstanding

- Real OpenWrt SDK/IPK build using the target release SDK.
- Privileged AF_PACKET live capture on the router.
- Hardware validation on the R7800, including NSS/QoS/kernel integration.
- Version-specific API catalog comparison, especially where Netify Agent
  releases differ.
- Full nDPI/Netify Agent parity.
