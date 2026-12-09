# DPI recognition status Go421

Go421 prioritizes application-name recognition rather than complete security
analysis. In the production capture reader, `dpi_risks` is disabled by default;
DNS, SNI, QUIC, HTTP/2 and the existing application dissectors remain active.
BPF is attached before SO_RCVBUF; the fallback order is known-port filter,
compact all-TCP/UDP filter, and finally IP-only. Live router acceptance and a
CPU A/B test remain open. Go420 and earlier risk ports are retained for
historical reference but are not active in the standard path.

Go420 adds the previously unset nDPI risk flag `NDPI_TLS_ALPN_SNI_MISMATCH`:
when visible SNI is missing, the first ALPN extension is checked according to
nDPI's comma-separated 255-byte collection string; a token whose first byte is
lowercase `h` sets the ALPN/SNI mismatch bit in addition to `TLS_MISSING_SNI`.
The check matches the current nDPI development heuristic and is case-sensitive.
`TLS_NOT_CARRYING_HTTPS` distinguishes a missing ALPN extension from an
existing but empty extension.

Go419 also adds `NDPI_NON_PQC_FLOW` for TLS 1.3 based on a visible final
ServerHello key-share group. A ClientHello from the same flow is required;
the three RFC 10024 ML-KEM hybrids are excluded, and a HelloRetryRequest alone
does not end the check.

Go418 previously corrected the capture operating mode: full capture of all
TCP/UDP ports is no longer enabled by default. DNS, TLS/SNI and the existing
BPF service-port candidates remain active in standard mode. Full-port DPI can
be explicitly enabled with `dpi_capture_all_ports=1`. Existing UCI settings
remain in force on installations that already have a saved value.

Go417 hardened the detection and test pipeline: an empty exported
`NATIVE_DPI_ALL_PORTS` is treated as a missing override; DNS/TCP differential
tests use 40 deterministic seeds with the bundled BusyBox oracle; the domain
updater E2E test uses a local fixture server; and risk-bitmap validation uses
`NDPI_MAX_RISK` from nDPI 6.0.

Detection features retained from earlier releases include Slow-DoS, Discord
Call, Free Fire, JSON, MessagePack, Meshtastic, SBE, Iris, NetMotion, Nebula,
Yggdrasil, and TLS-SNI/ALPN rules for GitHub, YouTube Kids, Proton, AnyDesk
and libp2p. Netify application IDs, Netify protocol IDs and nDPI detector IDs
remain separate namespaces; unverified IDs are not added.

## Verified Go420 checks

- Targeted TLS parser/risk regressions, including ALPN/SNI and bidirectional
  publication: **passed**.
- Complete `go test ./...`: **not accepted** (the run was stopped by the
  execution time limit).
- `go build ./...`, `go vet ./...`, compile-only for all test packages, static
  ARMv7 cross-build, both OpenWrt verifier scripts and SDK-wrapper mock test:
  **passed**.
- Complete OpenWrt SDK/IPK build: **not performed**.

## Still outstanding

- No real OpenWrt SDK/IPK build.
- No privileged live-capture/router test or before/after CPU measurement.
- No test with a real installed Netify v5 community signature file.
