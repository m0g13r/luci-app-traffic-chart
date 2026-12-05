#!/bin/sh
# Test the generic SDK wrapper with a disposable SDK-shaped mock tree.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
BUILD_SCRIPT="$ROOT/openwrt/build-sdk.sh"
PKG_VERSION=$(sed -n 's/^PKG_VERSION:=//p' "$ROOT/openwrt/package/traffic-chart/Makefile")
[ -n "$PKG_VERSION" ] || { echo "test-openwrt-sdk-script: missing package version" >&2; exit 1; }
export PKG_VERSION
MOCK=$(mktemp -d "${TMPDIR:-/tmp}/trafficchart-sdk-test.XXXXXX")
cleanup() { rm -rf "$MOCK"; }
trap cleanup EXIT HUP INT TERM
SDK="$MOCK/sdk"
mkdir -p "$SDK/include" "$SDK/scripts" "$SDK/bin"
: > "$SDK/include/toplevel.mk"
: > "$SDK/include/version.mk"
printf 'CONFIG_VERSION_NUMBER="24.10.6"\n' > "$SDK/.config"
printf 'src-git packages https://example.invalid/packages;openwrt-24.10\n' > "$SDK/feeds.conf"
printf '%s\n' 'original-feed-config' > "$MOCK/feeds.conf.expected"
cp "$SDK/feeds.conf" "$MOCK/feeds.conf.expected"

cat > "$SDK/scripts/feeds" <<'FEEDS_EOF'
#!/bin/sh
set -eu
cmd=$1
shift
case "$cmd" in
  update)
    mkdir -p feeds/packages/lang/golang feeds/luci/modules/luci-base
    : > feeds/packages/lang/golang/golang-values.mk
    : > feeds/luci/modules/luci-base/Makefile
    printf 'update %s\n' "$*" >> "$MOCK_FEEDS_LOG"
    ;;
  install)
    printf 'install %s\n' "$*" >> "$MOCK_FEEDS_LOG"
    ;;
  *) exit 2 ;;
esac
FEEDS_EOF
chmod +x "$SDK/scripts/feeds"
cat > "$MOCK/make" <<'MAKE_EOF'
#!/bin/sh
set -eu
[ "$1" = package/traffic-chart/compile ]
mkdir -p bin/packages/mipsel_24.10/base
: > "bin/packages/mipsel_24.10/base/luci-app-traffic-chart_${PKG_VERSION}-1_mipsel_24kc.ipk"
: > "bin/packages/mipsel_24.10/base/luci-app-traffic-chart-dns-redirect_${PKG_VERSION}-1_all.ipk"
printf 'make %s\n' "$*" >> "$MOCK_MAKE_LOG"
MAKE_EOF
chmod +x "$MOCK/make"
export PATH="$MOCK:$PATH" MOCK_FEEDS_LOG="$MOCK/feeds.log" MOCK_MAKE_LOG="$MOCK/make.log"

"$BUILD_SCRIPT" "$SDK"
[ -f "$SDK/bin/packages/mipsel_24.10/base/luci-app-traffic-chart_${PKG_VERSION}-1_mipsel_24kc.ipk" ]
grep -Fq 'update packages luci' "$MOCK_FEEDS_LOG"
grep -Fq 'install -p packages golang' "$MOCK_FEEDS_LOG"
grep -Fq 'install -p packages sqm-scripts' "$MOCK_FEEDS_LOG"
grep -Fq 'install -p luci luci-base' "$MOCK_FEEDS_LOG"
grep -Fq 'make package/traffic-chart/compile V=s' "$MOCK_MAKE_LOG"
[ ! -e "$SDK/package/traffic-chart" ] && [ ! -L "$SDK/package/traffic-chart" ]
cmp "$SDK/feeds.conf" "$MOCK/feeds.conf.expected"

# Reject pre-24.10 SDKs before touching feeds or package symlinks.
printf 'CONFIG_VERSION_NUMBER="23.05.5"\n' > "$SDK/.config"
if "$BUILD_SCRIPT" "$SDK" >"$MOCK/old.out" 2>"$MOCK/old.err"; then
    echo "test-openwrt-sdk-script: accepted OpenWrt 23.05 SDK" >&2
    exit 1
fi
grep -Fq 'older than the supported baseline 24.10' "$MOCK/old.err"

# Snapshot and newer release-candidate version strings are also accepted.
printf 'CONFIG_VERSION_NUMBER="SNAPSHOT"\n' > "$SDK/.config"
"$BUILD_SCRIPT" "$SDK" >/dev/null
printf 'CONFIG_VERSION_NUMBER="25.12-SNAPSHOT"\n' > "$SDK/.config"
"$BUILD_SCRIPT" "$SDK" >/dev/null

echo "test-openwrt-sdk-script: PASS (version floor, SNAPSHOT/newer releases, SDK feed use, package installation, IPK discovery, cleanup, feeds.conf preservation)"
