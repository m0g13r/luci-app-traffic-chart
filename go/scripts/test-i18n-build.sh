#!/bin/sh
# Validate language-package versioning and release integration with a tiny PO
# fixture; create real IPKs without invoking an architecture compiler.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/trafficchart-i18n-test.XXXXXX")
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT HUP INT TERM

FIXTURE="$TMP/project"
mkdir -p "$FIXTURE/po/cs" "$FIXTURE/po/de" "$FIXTURE/po/templates"
cp "$ROOT/build-i18n.sh" "$ROOT/mkpkg.sh" "$ROOT/package.conf" \
   "$ROOT/package-i18n.conf" "$ROOT/po2lmo.py" "$ROOT/VERSION" "$FIXTURE/"

for lang in cs de; do
    cat > "$FIXTURE/po/$lang/language-name" <<EOF_LANG
$lang test language
EOF_LANG
    case "$lang" in cs) translated=Ahoj ;; de) translated=Hallo ;; esac
    cat > "$FIXTURE/po/$lang/traffic-chart.po" <<EOF_PO
msgid ""
msgstr ""
"Content-Type: text/plain; charset=UTF-8\\n"
"Language: $lang\\n"

msgid "Hello"
msgstr "$translated"
EOF_PO
done

expected_langs=2
expected_catalogs=2
release_version=$(tr -d ' \r' < "$FIXTURE/VERSION" | head -n 1)
expected_version=${release_version%-r*}
expected_release=${release_version##*-r}
[ -n "$expected_version" ] && [ -n "$expected_release" ] || {
    echo "test-i18n-build: malformed VERSION: $release_version" >&2
    exit 1
}

# package-i18n.conf must derive its fallback version from the project's VERSION,
# not the stale historical hard-coded default.
(
    set -eu
    SRC="$FIXTURE"
    unset PKG_VERSION PKG_RELEASE || true
    . "$FIXTURE/package-i18n.conf"
    [ "$PKG_VERSION" = "$expected_version" ] || { echo "package-i18n.conf version=$PKG_VERSION, want $expected_version" >&2; exit 1; }
    [ "$PKG_RELEASE" = "$expected_release" ] || { echo "package-i18n.conf release=$PKG_RELEASE, want $expected_release" >&2; exit 1; }
)

# Compile each fixture PO with the bundled compiler and create actual IPKs.
MKPKG="$FIXTURE/mkpkg.sh" OUT="$TMP/dist-real" PACKAGE_FORMAT=ipk \
    "$FIXTURE/build-i18n.sh" >/dev/null
actual=$(find "$TMP/dist-real" -maxdepth 1 -type f -name "luci-i18n-traffic-chart-*_${expected_version}-r${expected_release}_all.ipk" | wc -l | tr -d ' ')
[ "$actual" = "$expected_langs" ] || { echo "real language IPKs=$actual, want $expected_langs" >&2; exit 1; }
actual_lmos=$(find "$FIXTURE/build/i18n" -type f -name '*.lmo' | wc -l | tr -d ' ')
[ "$actual_lmos" = "$expected_catalogs" ] || { echo "LMO catalogs=$actual_lmos, want $expected_catalogs" >&2; exit 1; }

# A lightweight fake compiler and package builder exercise default mode and
# verify that the main app package and all translations receive identical
# version/release values and the correct architecture/dependency metadata.
MOCK="$TMP/mkpkg-mock"
PO_MOCK="$TMP/po2lmo-mock"
LOG="$TMP/mkpkg.log"
cat > "$MOCK" <<'MOCK_EOF'
#!/bin/sh
set -eu
SRC=${SRC:?SRC not set}
CMD=${CMD:-all}
PKG_CONF=${PKG_CONF:-$SRC/package.conf}
. "$PKG_CONF"
printf '%s\t%s\t%s\t%s\t%s\t%s\n' \
    "${PKG_NAME:-}" "${PKG_VERSION:-}" "${PKG_RELEASE:-}" \
    "${ARCH:-}" "${DEPENDS:-}" "${1:-}" >> "$I18N_TEST_LOG"
MOCK_EOF
cat > "$PO_MOCK" <<'PO_MOCK_EOF'
#!/bin/sh
set -eu
printf 'mock-lmo\n' > "$2"
PO_MOCK_EOF
chmod +x "$MOCK" "$PO_MOCK"
: > "$TMP/fake-trafficchartd"
: > "$LOG"
BUILD_MAIN=1 MKPKG="$MOCK" PO2LMO="$PO_MOCK" OUT="$TMP/out-with-main" \
    PACKAGE_FORMAT=ipk ARCH=x86_64 BIN="$TMP/fake-trafficchartd" \
    I18N_TEST_LOG="$LOG" "$FIXTURE/build-i18n.sh" >/dev/null
actual=$(wc -l < "$LOG" | tr -d ' ')
[ "$actual" -eq $((expected_langs + 1)) ] || { echo "default build packages=$actual, want $((expected_langs + 1))" >&2; exit 1; }
awk -F '\t' -v version="$expected_version" -v release="$expected_release" '
    NR == 1 { if ($1 != "luci-app-traffic-chart" || $2 != version || $3 != release || $4 != "x86_64") exit 1; next }
    $1 !~ /^luci-i18n-traffic-chart-/ || $2 != version || $3 != release || $4 != "all" || $5 != "luci-app-traffic-chart" { exit 1 }
' "$LOG" || { echo "default build did not keep app/translation package versions aligned" >&2; exit 1; }

# Run the real multi-architecture orchestrator with stubbed Go/package tools.
# This proves it builds the app and meta package first, then adds every language
# pack once as an architecture-independent package.
RELEASE_FIXTURE="$TMP/release-project"
mkdir -p "$RELEASE_FIXTURE/go" "$RELEASE_FIXTURE/po"
cp "$ROOT/build-all.sh" "$ROOT/build-i18n.sh" "$ROOT/package.conf" \
   "$ROOT/package-i18n.conf" "$ROOT/package-dns-redirect.conf" \
   "$ROOT/po2lmo.py" "$ROOT/VERSION" "$RELEASE_FIXTURE/"
cp -R "$FIXTURE/po/cs" "$FIXTURE/po/de" "$RELEASE_FIXTURE/po/"
printf 'module example.invalid/trafficchart\n\ngo 1.22\n' > "$RELEASE_FIXTURE/go/go.mod"
RELEASE_MOCK="$TMP/release-mkpkg"
RELEASE_PO_MOCK="$TMP/release-po2lmo"
RELEASE_GO_BIN="$TMP/release-bin"
RELEASE_LOG="$TMP/release-packages.log"
mkdir -p "$RELEASE_GO_BIN"
cat > "$RELEASE_MOCK" <<'RELEASE_MKPKG_EOF'
#!/bin/sh
set -eu
SRC=${SRC:?SRC not set}
CMD=${1:-all}
PKG_CONF=${PKG_CONF:-$SRC/package.conf}
. "$PKG_CONF"
printf '%s\t%s\t%s\t%s\t%s\n' \
    "${PKG_NAME:-}" "${PKG_VERSION:-}" "${PKG_RELEASE:-}" \
    "${ARCH:-}" "${DEPENDS:-}" >> "$RELEASE_LOG"
RELEASE_MKPKG_EOF
cat > "$RELEASE_PO_MOCK" <<'RELEASE_PO_EOF'
#!/bin/sh
set -eu
printf 'mock-lmo\n' > "$2"
RELEASE_PO_EOF
cat > "$RELEASE_GO_BIN/go" <<'RELEASE_GO_EOF'
#!/bin/sh
set -eu
out=
while [ "$#" -gt 0 ]; do
    if [ "$1" = -o ]; then shift; out=$1; fi
    shift || true
done
[ -n "$out" ] || { echo "mock go: -o missing" >&2; exit 1; }
mkdir -p "$(dirname "$out")"
printf 'mock-daemon\n' > "$out"
chmod 0755 "$out"
RELEASE_GO_EOF
chmod +x "$RELEASE_MOCK" "$RELEASE_PO_MOCK" "$RELEASE_GO_BIN/go"
: > "$RELEASE_LOG"
PATH="$RELEASE_GO_BIN:$PATH" FORMATS=ipk \
    BUILD="$TMP/release-build" DIST="$TMP/release-dist" \
    MKPKG="$RELEASE_MOCK" PO2LMO="$RELEASE_PO_MOCK" \
    RELEASE_LOG="$RELEASE_LOG" "$RELEASE_FIXTURE/build-all.sh" x86_64 >/dev/null
actual=$(wc -l < "$RELEASE_LOG" | tr -d ' ')
[ "$actual" = "4" ] || { echo "build-all package actions=$actual, want 4 (app, meta, 2 languages)" >&2; exit 1; }
awk -F '\t' -v version="$expected_version" -v release="$expected_release" '
    NR == 1 { if ($1 != "luci-app-traffic-chart" || $2 != version || $3 != release || $4 != "x86_64") exit 1; next }
    NR == 2 { if ($1 != "luci-app-traffic-chart-dns-redirect" || $2 != version || $3 != release || $4 != "all") exit 1; next }
    $1 !~ /^luci-i18n-traffic-chart-/ || $2 != version || $3 != release || $4 != "all" || $5 != "luci-app-traffic-chart" { exit 1 }
' "$RELEASE_LOG" || { echo "build-all language package metadata/version mismatch" >&2; exit 1; }

# The standard multi-arch and SDK release entry points must both invoke the
# language-package builder, and their opt-out switches must be documented.
grep -Fq 'build-i18n.sh' "$ROOT/build-all.sh" || { echo "build-all.sh does not invoke build-i18n.sh" >&2; exit 1; }
grep -Fq 'build-i18n.sh' "$ROOT/openwrt/build-sdk.sh" || { echo "build-sdk.sh does not invoke build-i18n.sh" >&2; exit 1; }
grep -Fq 'BUILD_I18N=0' "$ROOT/build-all.sh" || { echo "build-all.sh missing BUILD_I18N opt-out" >&2; exit 1; }
grep -Fq 'BUILD_I18N=0' "$ROOT/openwrt/build-sdk.sh" || { echo "build-sdk.sh missing BUILD_I18N opt-out" >&2; exit 1; }

echo "test-i18n-build: PASS ($expected_langs real language IPKs, $expected_catalogs LMO catalogs, package version $expected_version-r$expected_release, build-all and SDK integration)"
