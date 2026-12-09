#!/bin/sh
# Verify build-all reuses one GOARCH/ABI binary within a run, but never
# reuses a stale binary from an earlier run with potentially changed sources.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/trafficchart-build-all-test.XXXXXX")
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT HUP INT TERM

PROJECT="$TMP/project"
BIN_DIR="$TMP/bin"
BUILD_DIR="$TMP/build"
DIST_DIR="$TMP/dist"
mkdir -p "$PROJECT/go" "$BIN_DIR" "$BUILD_DIR" "$DIST_DIR"
cp "$ROOT/build-all.sh" "$PROJECT/build-all.sh"
printf 'Go442\n' > "$PROJECT/VERSION"
printf 'module build-all-test\n\ngo 1.22\n' > "$PROJECT/go/go.mod"

cat > "$BIN_DIR/go" <<'GO_EOF'
#!/bin/sh
set -eu
output=
while [ "$#" -gt 0 ]; do
    if [ "$1" = -o ]; then
        shift
        output=${1:-}
        break
    fi
    shift
done
[ -n "$output" ] || { echo "mock go: missing -o" >&2; exit 2; }
calls=0
[ ! -f "$GO_CALLS" ] || calls=$(cat "$GO_CALLS")
calls=$((calls + 1))
printf '%s' "$calls" > "$GO_CALLS"
mkdir -p "$(dirname "$output")"
printf '%s\n' "$GO_BUILD_VERSION" > "$output"
GO_EOF
chmod 0755 "$BIN_DIR/go"

cat > "$TMP/mkpkg.sh" <<'MKPKG_EOF'
#!/bin/sh
set -eu
[ "${ARCH:-}" = all ] && exit 0
mkdir -p "$OUT"
cp "$BIN" "$OUT/$ARCH.payload"
MKPKG_EOF
chmod 0755 "$TMP/mkpkg.sh"

export PATH="$BIN_DIR:$PATH"
export GO_CALLS="$TMP/go-calls"
export BUILD="$BUILD_DIR" DIST="$DIST_DIR" MKPKG="$TMP/mkpkg.sh"
export FORMATS=ipk BUILD_I18N=0

# Two OpenWrt architecture selectors share linux/arm64 and must compile once
# during this invocation, while both packages must use that binary.
GO_BUILD_VERSION=source-A sh "$PROJECT/build-all.sh" aarch64_cortex-a53 aarch64_cortex-a72 >/dev/null
[ "$(cat "$GO_CALLS")" = 1 ] || {
    echo "build-all: shared arm64 ABI was built more than once in one invocation" >&2
    exit 1
}
[ "$(cat "$DIST_DIR/aarch64_cortex-a53.payload")" = source-A ]
[ "$(cat "$DIST_DIR/aarch64_cortex-a72.payload")" = source-A ]

# A second invocation represents a changed project source. It must rebuild
# the existing variant rather than silently packaging the old binary.
GO_BUILD_VERSION=source-B sh "$PROJECT/build-all.sh" aarch64_cortex-a53 >/dev/null
[ "$(cat "$GO_CALLS")" = 2 ] || {
    echo "build-all: second invocation did not rebuild the changed source" >&2
    exit 1
}
[ "$(cat "$DIST_DIR/aarch64_cortex-a53.payload")" = source-B ] || {
    echo "build-all: second invocation packaged a stale binary" >&2
    exit 1
}

echo "test-build-all-fresh-binary: PASS (one build per ABI per invocation; changed source rebuilt on next invocation)"
