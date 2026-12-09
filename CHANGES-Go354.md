# Go354 – First SNI Snapshot Flush Timing

The original SNI reader publishes the first changed map immediately because
its `lastflush` clock starts at zero. The Go metadata engine now preserves that
first-observation behavior and uses the last successful map flush—not an
idle timer tick—to enforce the two-second minimum between later snapshots.

## Verification

The focused regression verifies that a newly detected first ClientHello is
published to `sni.map` during packet processing.
