# Go405 single-path architecture candidate

## Scope

This candidate changes the internal data path between native capture/DPI and
conntrack aggregation. It is not a cosmetic process-count change and it is not
a measured CPU release. The goal is to avoid doing the same stream/wire parsing
and metadata serialization/parse work twice inside one backend.

## Runtime ownership

The regular OpenWrt service starts one `/usr/bin/trafficchartd` backend. That
process owns:

- the conntrack/aggregation loop;
- one supervised AF_PACKET capture worker running as a goroutine;
- one process-wide RSS memory guard and one shutdown lifecycle.

Optional reverse-DNS and domain-update jobs remain separate procd workers.
The standalone `trafficchartd capture` command remains for diagnostics and
legacy/standalone operation, but the normal init script does not start it.

## Shared packet-analysis work

The capture socket and existing BPF filter are not replaced. The architecture
reuses decoded results at the places where the previous engines repeated work:

1. **UDP DNS:** for UDP/53, capture decodes the DNS wire message once before
   engine dispatch. Native-DPI DNS risk analysis and the DNS observer consume
   the same validated result.
2. **DNS over TCP:** when the DNS observer is enabled, one bounded TCP
   reassembler produces complete DNS frames and decodes each frame once. The
   DNS observer and Native DPI consume the shared decoded messages. The old
   standalone Native-DPI path remains when the DNS observer is disabled or the
   packet is not on this integrated path.
3. **TLS/SNI:** SNI and Native DPI use the same TCP stream state for TLS
   handshake inspection. The SNI engine publishes parsed ClientHello and
   ServerHello fields for the Native-DPI engine to consume. The shipped SNI
   parser fallback remains for legacy/multi-record cases where exact acceptance
   behavior must be retained. Other application dissectors keep their
   protocol-specific TCP state; this is not a universal one-parser-for-all-
   protocols rewrite.

The engines and their detection policies remain separate. Shared parsing does
not disable either engine and does not change application labels, risk rules,
protocol budgets or registration policy.

## Internal metadata handoff

`CaptureMetadataStore` is the in-process producer/consumer boundary. Capture
publishes immutable, typed snapshots for DNS live/retained rows, SNI, TLS
fingerprints, Native DPI, GTP, VLAN and capture-MAC state. The aggregator reads
the snapshot pointer and consumes the typed values directly; it does not open,
split or parse those map files once a corresponding snapshot is published.

Snapshots use copy-on-write publication:

- each data family has its own source version;
- unchanged slices/maps are reused from the prior immutable snapshot;
- only a changed family is rebuilt;
- MAC mappings are republished when their next expiry boundary is reached;
- SNI lookup indexes are rebuilt only on source change, invalidation change or
  expiry boundary, rather than on every aggregator poll.
- The aggregator pins one immutable capture generation at poll start, so DNS,
  SNI, DPI, GTP, VLAN and MAC readers cannot mix snapshots if capture publishes
  while a poll is in progress.

The versioned `.map` files are still atomically written as external legacy and
diagnostic outputs. This preserves existing file consumers and standalone
fallback behavior, but the files are no longer the internal handoff between
Capture and the co-hosted Aggregator. Thus file output/serialization still has
a compatibility cost; the duplicated internal file read/parse path is removed.

## Filter and detector preservation

The BPF filter implementation was compared with the supplied Go405 source.
The `buildIPTransportFilter` and `buildIPOnlyFilter` definitions are unchanged;
the only changes in `capture_packet_linux.go` are the packet-reader panic
boundary and its `runtime/debug` import. No BPF rule was removed or narrowed by
this architecture patch. The architecture changes reuse parser results and
metadata state; they do not remove registered detection engines or reduce
DPI budgets.

The standalone/file-reader paths remain available for tests, diagnostics and
legacy deployments. The integrated OpenWrt path uses in-memory snapshots.

## Lifecycle

The backend cancels capture first during shutdown. Capture closes sockets and
flushes final metadata before the backend completes its own shutdown. Capture
panics are recovered at the worker boundary, logged with a stack trace and
retried; a single capture worker failure does not automatically terminate
conntrack aggregation. The shared process-wide memory guard supervises the
combined backend RSS. The capture worker does not create a second RSS guard.

## Verification

Passed in the local source tree:

- `go build ./...`
- `go vet ./...`
- targeted tests for shared DNS/UDP and DNS/TCP, shared TLS/SNI,
  metadata snapshot publication/consumption, empty-SNI initial state and
  generation pinning across a poll
- targeted Capture filter, DNS risk and TLS ClientHello/ServerHello regression
  tests
- static `linux/arm`, `GOARM=7`, CGO-disabled build (ELF32 ARM EABI5)
- `sh -n openwrt/trafficchart`

The complete `internal/traffic` test suite did not finish in the available test
window and is not claimed as passed. An OpenWrt SDK/IPK build, live AF_PACKET
validation and an R7800 performance comparison have not been performed.

## Performance acceptance gate

No CPU saving is claimed. Acceptance requires an A/B run on the R7800 using the
original Go405 and this candidate with the same traffic mix, WAN byte rate,
packet rate, interfaces, enabled detection features and runtime duration. The
comparison must also verify application/DPI/risk metadata parity and capture
loss counters. Only that measurement can establish whether this architecture
actually lowers CPU on the router.

## Follow-up: Native-DPI completed-flow hotpath

The CPU-hotpath follow-up adds three bounded optimizations to the already
classified-flow path:

- TCP stream lookup keys are constructed lazily, only in SMB, HTTP/IPP and
  DNS/TCP branches that may need an existing reassembly stream. Other
  completed applications no longer pay IPv6 expansion/string-key costs.
- The existing directional `dpi.map` text tuple keys are cached in the
  per-flow detection state after classification. This preserves the published
  text format while removing per-packet tuple formatting.
- Active completed flows refresh their directional DPI handoff row at most
  once every five seconds. The expiration is still extended when refreshed;
  the existing `recordWithRisk` persistence-dirty threshold is unchanged.

The additional refresh markers are stored as Unix-second `int64` values to
avoid adding two full `time.Time` objects to every flow state. The v2 follow-up
also replaces per-packet endpoint text formatting with `netip.Addr.Compare`
and numeric port ordering for internal flow canonicalization. Persisted
`dpi.map` and `gtp.map` tuple formats remain text-based and unchanged. No BPF
filter, protocol detector, detection budget, or capture logging/statistics
path is changed by this follow-up. See `CPU-HOTPATH-FOLLOWUP.md` and
`BENCHMARK-Go405-HOTPATH.md` for the corrected active-flow benchmark, profile
result and limitations.
