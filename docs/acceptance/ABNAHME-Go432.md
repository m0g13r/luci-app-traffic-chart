# Go432 acceptance

## Production code

- `GOPROXY=off GOSUMDB=off go build ./...` – passed.
- `GOPROXY=off GOSUMDB=off go vet ./...` – passed.
- Test-package compilation (`go test -c ./internal/traffic`) – passed.
- Targeted Netify regression group via `go test ./internal/traffic` – passed.
  Coverage includes the new destination-only `network_category` regression,
  soft-dissector expressions and first-match/app/protocol overrides,
  source/destination and local/other IP/MAC/port criteria, TLS version/cipher/
  ECH/JA4, address groups, signature-file reloads, domain/IP signatures,
  category index and category reloads, and Netify event serialization.

## OpenWrt

- Package-recipe verifier – passed (VERSION and PKG_VERSION aligned at 432).
- Dependency verifier – passed.
- SDK-wrapper mock test – passed; mock IPKs were created for the SDK test target.
- Separate package-build mock test – terminated by the outer time limit during
  the first host AMD64 build path; it is not counted as passed.
- No real OpenWrt SDK/IPK build and no live router test.

## ARMv7

- Static Linux/ARMv7-EABI5 cross-build with `CGO_ENABLED=0` – passed.
- File size: 6,488,216 bytes.
- SHA-256: `2408fec70aca1c64abd3cb4f8b8ab03d7a7785346e3b8c234ede5ee97657bc21`.
- The size is unchanged from Go431. No CPU or runtime improvement is claimed.

## Acceptance limits

- The complete test suite was not run in this round and is not marked as passed.
- The separate package-build mock test did not complete.
- A real OpenWrt SDK/IPK build and a live router test are still outstanding.
