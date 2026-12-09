# Go201 – End-to-end comparison of `get_domain_status` and `reset_history` against the original

Go201 reads the complete `get_domain_status` block from the unchanged
`traffic-chart_original/luci.trafficchart` and compares the Go RPC entry point
end-to-end with that exact script. The test runs in a private chroot so both
implementations can use the original hard-coded paths
`/tmp/trafficchart-db/state` and
`/var/run/trafficchart-domains.update.lock`. The Go side is started as a real
`trafficchartd` binary through the `luci.trafficchart` RPC symlink; the shell
side remains unchanged.

## Systematic deviations found and corrected

1. **Path contract.** The original does not know `TC_DOMAIN_STATE` or
   `TC_DOMAIN_LOCK`. Go nevertheless read these environment variables. The
   `get_domain_status` implementation now uses the original fixed paths; the
   E2E test deliberately sets incorrect override values and confirms that
   both sides read the same files.
2. **Response format.** The shell original uses a fixed `printf` format. The
   previous Go map serialization sorted JSON keys alphabetically and therefore
   differed in every response, even when the state file was missing. Go now
   emits the same field order and the same bytes.
3. **Sed/command-substitution semantics.** `getv()` returns all matching
   lines, not just the last duplicate key. Values are joined with LF; only
   trailing LF characters are removed, as with `$(...)`. A final entry without
   a terminating LF is also read.
4. **Number formatting.** Non-decimal values become `0`; valid decimal text,
   including leading zeroes and very large numbers, is passed raw into the
   `printf` format. Go no longer normalizes these values through a JSON encoder.
5. **JSON escaping.** The original function doubles backslashes, escapes
   quotation marks and removes CR. Other control characters are not normalized
   as JSON. Go reproduces exactly these operations.
6. **RUNNING check order.** The comparison with `RUNNING` takes place before
   CR removal by `json_escape`. A status value of `RUNNING\r` is therefore not
   treated as a stale run; CR is removed only for output.
7. **Lock file.** Go opens the lock file like the shell's `9>>LOCK`: write-only,
   append mode, with mode 0666 subject to the process umask. A free lock changes
   `RUNNING` to `FAILED`; a held updater lock leaves `RUNNING` unchanged.
8. **Timestamp text.** The RPC handler does not reformat timestamp strings;
   they are read byte-for-byte from the state file. The E2E test creates fixture
   timestamp text with BusyBox `date -u -d @1700000000` and compares it
   unchanged.

## End-to-end coverage

New test: `TestRPCDomainStatusEndToEndMatchesUnmodifiedShellInChroot` in
`rpcd_domain_status_e2e_linux_test.go`. It compares the exact stdout bytes of
`luci.trafficchart call get_domain_status` (unchanged shell original) and the
Go RPC binary for:

- missing state file and a readable directory used instead of the state file;
- updater success state with BusyBox `date` timestamp text;
- invalid numeric fields, leading zeroes, large numbers, quotes, backslashes
  and CRLF;
- duplicate keys and missing fields;
- a final state entry without a newline;
- an empty but readable state file;
- `RUNNING` without a lock (stale -> `FAILED`), with a held lock (`RUNNING`),
  and `RUNNING\r` (CR removal happens only after the status comparison).

## Verification

Passed:

- RPC-focused tests (`go test ./internal/traffic -run 'TestRPC'`);
- the new `get_domain_status` E2E test against the unchanged original;
- status tests with the race detector;
- daemon package tests;
- test compilation for all packages (`go test ./... -run '^$'`);
- `go vet ./...` and `go build ./...`;
- `make verify-layout` and `sh -n traffic-chart_original/luci.trafficchart`.

## `reset_history` – complete RPC flow compared with the original

The complete shell block (including `tc_mkdir_safe`) was also read line by
line and then compared as an unchanged BusyBox shell script against the real
Go RPC binary. Unlike `get_domain_status`, `OUT_DIR` is deliberately
configurable through `TC_OUT_DIR` here; both sides use the same respective test
path and the same host `/proc` tree.

Corrections and matched semantics:

1. **Process identity.** The original first validates `kill -0 "$AGG_PID"`
   and then reads the literal `/proc/$AGG_PID/cmdline`. A PID with leading
   zeroes can therefore pass `kill -0` but fail at the literal procfs path.
   Go no longer normalizes the text before this identity check. The legacy
   process `trafficchart-agg` is recognized; the native Go `trafficchartd`
   main process is also accepted by the Go port, while helper modes launched
   positionally are rejected. The latter is the necessary process-name change
   for the new binary; the old shell original knows only `trafficchart-agg`.
2. **Runtime directory.** `tc_mkdir_safe` (no final symlink component; create
   the directory if missing) and the subsequent `chmod 700` are separate
   steps. Go reproduces the two distinct error messages
   `cannot create runtime directory` and
   `cannot set runtime directory permissions`.
3. **Request file.** The request token has the form
   `AGG_PID.$$.$(date +%s)`. Go uses the same components: the validated PID
   text, the RPC process PID, and Unix seconds. The file is first written
   privately and completely, then published atomically as `reset.req` using a
   hard link. An existing file or symlink is not overwritten.
4. **ACK/timeout loop.** The original reads `reset.ack` exactly 24 times,
   each time before a one-second sleep, and performs no 25th check after the
   final sleep. Go now uses the same number of checks and the same order. On
   timeout, only `reset.req` bearing its own token is removed; a foreign
   request remains in place.
5. **Exit status.** Error responses are printed to stdout as in the shell block
   and end with exit status 1; they are not treated as successful RPC calls
   with exit status 0. The Go symlink entry point emits no additional log text
   on stderr for this response.

New test: `TestRPCResetHistoryEndToEndMatchesUnmodifiedShell` in
`rpcd_reset_history_e2e_linux_test.go`. Both sides run with the same BusyBox
applets. A controlled process with the legacy cmdline `trafficchart-agg`
simulates the aggregator; the test acknowledges requests by echoing the token
that was actually written. It checks a missing and invalid PID file, incorrect
process, leading zeroes in the PID text, an existing request file, symlink
runtime directory, successful ACK, request token and PID segments, Unix
seconds, `chmod 700`, and the complete 24-second timeout with token-bound
request deletion. Additional test: `TestRPCResetHistoryAggregatorCommandLineIdentity`
for the legacy aggregator, native Go daemon and helper process.

## Go201 verification

Passed:

- `go test ./internal/traffic -run 'TestRPC'` (all RPC-focused tests),
  including both E2E comparisons and the 24-second timeout;
- targeted race run for process-identity and domain-status tests;
- `go test ./cmd/trafficchartd`;
- test compilation for all packages (`go test ./... -run '^$'`);
- `go vet ./...` and `go build ./...`;
- `make verify-layout`, init shell syntax and gofmt.

The combined broad race run for both E2E harnesses exceeded the time limit and
is not counted as passed. The complete `go test ./...` suite, cross-architecture
builds and hardware tests are not accepted in this state. `restart`,
`update_domains` and `get_domain_groups` are still not part of these two
end-to-end comparisons.
