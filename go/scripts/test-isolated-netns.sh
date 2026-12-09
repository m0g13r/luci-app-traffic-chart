#!/bin/sh
# Execute the full Go suite in a disposable user/network namespace with
# sufficient mapped IDs for CAP_NET_ADMIN/CAP_NET_RAW and chroot --userspec.
set -eu

SCRIPT_PATH=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)/$(basename -- "$0")
GO_DIR=$(CDPATH= cd -- "$(dirname -- "$SCRIPT_PATH")/.." && pwd)
GO_BIN=${GO:-go}
export GO="$GO_BIN"

if [ "${TRAFFICCHART_TEST_IN_NETNS:-0}" != "1" ]; then
    export TRAFFICCHART_TEST_IN_NETNS=1
    exec unshare \
        --user \
        --net \
        --map-users 0:0:65536 \
        --map-groups 0:0:65536 \
        "$SCRIPT_PATH" "$@"
fi

# `go test ./...` must run from the module root, independent of the caller's
# working directory. SCRIPT_PATH is absolute so the namespace re-exec is stable.
cd "$GO_DIR"

if ! command -v ip >/dev/null 2>&1; then
    echo "test-isolated: iproute2 is required to bring up namespace loopback" >&2
    exit 1
fi

ip link set lo up

# Opt in to real kernel rules and packet-path tests. The live tests perform
# their own capability and kernel-feature checks; missing DNS redirect
# expressions remain an explicit, truthful skip rather than being hidden or
# mocked.
export TRAFFICCHART_LIVE_NFT_TEST=1
export TRAFFICCHART_LIVE_NFT_PACKET_TEST=1

# Keep the race flag on the test process itself. Using GOFLAGS=-race here
# would leak it into helper `go build` calls that intentionally set
# CGO_ENABLED=0 to create static OpenWrt fixture binaries.
if [ "${TRAFFICCHART_TEST_RACE:-0}" = "1" ]; then
    exec "$GO" test -race ./... -count=1 "$@"
fi

exec "$GO" test ./... -count=1 "$@"
