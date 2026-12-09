# Go353 – Legacy DNS `dns.old` Flush Cadence

The original `trafficchart-dns` checks its retained-expired-answer map on DNS
packet records, at most once per minute, and only publishes when its legacy
count/expiry/keep signature changes. Go now triggers this check on DNS packet
arrival instead of on the periodic live-map tick, and still forces the final
snapshot when the capture reader exits.

## Verification

The focused regression verifies that a changed retained-answer set is not
published before 60 seconds and is published at the next DNS packet at the
minute boundary. The existing DNS map ordering and output comparisons remain
applicable.
