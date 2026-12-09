#!/bin/sh
# Cross-compile for every architecture in OpenWrt 24.10's GO_ARCH_DEPENDS.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
GO_BIN=${GO:-go}
command -v "$GO_BIN" >/dev/null 2>&1 || { echo "target-matrix: Go compiler not found: $GO_BIN" >&2; exit 1; }
TMP=$(mktemp -d "${TMPDIR:-/tmp}/trafficchart-target-matrix.XXXXXX")
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT HUP INT TERM

# Build from an isolated source copy. Go442 deliberately has no external Go
# module dependencies, so all target builds use GOPROXY=off from the outset.
BUILD_ROOT="$TMP/go"
mkdir -p "$BUILD_ROOT"
cp -a "$ROOT/go/." "$BUILD_ROOT/"

default_gomodcache=$($GO_BIN env GOMODCACHE)
GO_MOD_CACHE_DIR=${GO_MOD_CACHE_DIR:-"$default_gomodcache"}

# Mirrors the exact OpenWrt 24.10 packages feed GO_ARCH_DEPENDS selector and
# go_arch() normalization in lang/golang/golang-values.mk.
# ARCH|GOARCH|extra compiler ABI env
while IFS='|' read -r arch goarch extra; do
    [ -n "$arch" ] || continue
    echo "target-matrix: $arch -> linux/$goarch${extra:+ ($extra)}"
    (
        cd "$BUILD_ROOT"
        env GOOS=linux GOMODCACHE="$GO_MOD_CACHE_DIR" GOARCH="$goarch" CGO_ENABLED=0 GOENV=off GOTOOLCHAIN=local \
            GOPROXY=off GOSUMDB=off $extra \
            "$GO_BIN" build -trimpath -buildvcs=false -ldflags='-s -w' \
            -o "$TMP/trafficchartd-$arch" ./cmd/trafficchartd
    )
    [ -s "$TMP/trafficchartd-$arch" ] || { echo "target-matrix: no output for $arch" >&2; exit 1; }
done <<'MATRIX'
aarch64|arm64|
arm|arm|GOARM=5
i386|386|GO386=sse2
i686|386|GO386=sse2
loongarch64|loong64|
mips|mips|GOMIPS=softfloat
mips64|mips64|GOMIPS64=softfloat
mips64el|mips64le|GOMIPS64=softfloat
mipsel|mipsle|GOMIPS=softfloat
riscv64|riscv64|
x86_64|amd64|GOAMD64=v1
MATRIX

echo "target-matrix: PASS (11 OpenWrt GO_ARCH_DEPENDS selectors cross-compiled offline with no external Go modules; CGO disabled)"
