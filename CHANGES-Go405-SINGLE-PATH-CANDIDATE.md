# Go405 single-path architecture candidate – changes

- Co-host conntrack aggregation and AF_PACKET capture in one `trafficchartd`
  process with a shared RSS memory guard and graceful shutdown.
- Introduce `CaptureMetadataStore` with immutable typed snapshots for DNS, SNI,
  TLS fingerprints, Native DPI, GTP, VLAN and capture-MAC metadata.
- Make integrated aggregator loaders consume those snapshots directly rather
  than reopening and reparsing the corresponding `.map` files.
- Reuse unchanged snapshot data families and avoid rebuilding SNI lookup maps
  on every poll; pin one immutable capture generation for each aggregation
  poll to prevent mixed-generation reads.
- Decode UDP DNS once and share the validated result between DNS observation
  and Native-DPI risk handling.
- Use one shared DNS-over-TCP reassembler/decoder for the integrated DNS
  observer and Native-DPI path where enabled.
- Share TLS stream and parsed ClientHello/ServerHello state between SNI and
  Native DPI, retaining legacy SNI parsing fallback for compatibility cases.
- Keep atomic `.map` files as external compatibility/diagnostic output; they
  are no longer the internal handoff.
- Keep BPF filter definitions, detection engine registration and detector
  policies intact; add panic containment to the packet-reader worker.

This candidate has passed targeted DNS/TLS/Capture/snapshot regression tests,
`go build ./...`, `go vet ./...`, command/libinjection tests, shell syntax
validation and a static ARMv7 build. The full `internal/traffic` suite did not
finish in the available test window. The OpenWrt SDK/IPK build and live R7800
CPU/parity comparison remain outstanding. No CPU improvement is claimed.

## CPU-hotpath follow-up

- Avoid unconditional SNI address expansion/string-key construction for every
  payload packet after a flow has already been classified. The SNI stream map is
  checked lazily only by SMB, HTTP/IPP and DNS/TCP paths that need it.
- Cache the existing directional DPI map tuple strings in each classified
  flow state so completed-flow packets do not rebuild them.
- Limit DPI handoff row refreshes to once per direction per five seconds while
  retaining the existing TTL update and map dirty threshold.
- Add completed-flow TCP/UDP benchmarks for 256 preclassified flows over IPv4
  and IPv6, plus regression tests for cached direction keys, TTL refresh,
  missing-row recovery and lazy TCP stream lookup.

Corrected local completed-flow microbenchmarks show a 79.6–80.1% reduction for
IPv4 and 89.3–90.7% for IPv6 with heap allocations reduced to zero in the
benchmarked path. This is not a measured R7800 overall CPU reduction. The full
`internal/traffic` suite exceeded 300 seconds; targeted relevant groups,
`go build`, `go vet`, test compilation and static ARMv7 cross-build passed.
