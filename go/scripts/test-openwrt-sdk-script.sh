#!/bin/sh
# Test the generic SDK wrapper with a disposable SDK-shaped mock tree.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
BUILD_SCRIPT="$ROOT/openwrt/build-sdk.sh"
PKG_VERSION=$(sed -n 's/^PKG_VERSION:=//p' "$ROOT/openwrt/package/traffic-chart/Makefile")
[ -n "$PKG_VERSION" ] || { echo "test-openwrt-sdk-script: missing package version" >&2; exit 1; }
release_version=$(tr -d ' \r' < "$ROOT/VERSION" | head -n 1)
expected_version=${release_version%-r*}
expected_release=${release_version##*-r}
[ "$PKG_VERSION" = "$expected_version" ] && [ -n "$expected_release" ] \
    || { echo "test-openwrt-sdk-script: package Makefile and VERSION are not aligned" >&2; exit 1; }
export PKG_VERSION
export PKG_RELEASE=$expected_release
# Use mock package/compiler tools so the SDK-wrapper test exercises the default
# language-package integration without creating project dist/ artifacts.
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
case "${MOCK_PACKAGE_FORMAT:-ipk}" in
  ipk)
    app="bin/packages/mipsel_24.10/base/luci-app-traffic-chart_${PKG_VERSION}-${PKG_RELEASE}_mipsel_24kc.ipk"
    dns="bin/packages/mipsel_24.10/base/luci-app-traffic-chart-dns-redirect_${PKG_VERSION}-${PKG_RELEASE}_all.ipk"
    ;;
  apk)
    app="bin/packages/mipsel_24.10/base/luci-app-traffic-chart-${PKG_VERSION}-r${PKG_RELEASE}.apk"
    dns="bin/packages/mipsel_24.10/base/luci-app-traffic-chart-dns-redirect-${PKG_VERSION}-r${PKG_RELEASE}.apk"
    ;;
  *) echo "unknown MOCK_PACKAGE_FORMAT=$MOCK_PACKAGE_FORMAT" >&2; exit 2 ;;
esac
case "${MOCK_MAKE_MODE:-full}" in
  full) : > "$app"; : > "$dns" ;;
  no-output) : ;;
  main-only) : > "$app" ;;
  dns-only) : > "$dns" ;;
  *) echo "unknown MOCK_MAKE_MODE=$MOCK_MAKE_MODE" >&2; exit 2 ;;
esac
printf 'make %s\n' "$*" >> "$MOCK_MAKE_LOG"
MAKE_EOF
chmod +x "$MOCK/make"
cat > "$MOCK/mkpkg" <<'MKPKG_EOF'
#!/bin/sh
set -eu
SRC=${SRC:?SRC not set}
CMD=${1:-all}
PKG_CONF=${PKG_CONF:-$SRC/package.conf}
. "$PKG_CONF"
printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "${PKG_NAME:-}" "${PKG_VERSION:-}" "${PKG_RELEASE:-}" \
    "${ARCH:-}" "${DEPENDS:-}" "$CMD" "${APK:-}" >> "$MOCK_I18N_LOG"
MKPKG_EOF
cat > "$MOCK/po2lmo" <<'PO2LMO_EOF'
#!/bin/sh
set -eu
printf 'mock-lmo\n' > "$2"
PO2LMO_EOF
chmod +x "$MOCK/mkpkg" "$MOCK/po2lmo"
export PATH="$MOCK:$PATH" MOCK_FEEDS_LOG="$MOCK/feeds.log" MOCK_MAKE_LOG="$MOCK/make.log"
export BUILD_I18N=1 MKPKG="$MOCK/mkpkg" PO2LMO="$MOCK/po2lmo" MOCK_PACKAGE_FORMAT=ipk
export I18N_OUT="$MOCK/i18n-dist" MOCK_I18N_LOG="$MOCK/i18n.log"

"$BUILD_SCRIPT" "$SDK"
[ -f "$SDK/bin/packages/mipsel_24.10/base/luci-app-traffic-chart_${PKG_VERSION}-${PKG_RELEASE}_mipsel_24kc.ipk" ]
grep -Fq 'update packages luci' "$MOCK_FEEDS_LOG"
grep -Fq 'install -p packages golang' "$MOCK_FEEDS_LOG"
grep -Fq 'install -p packages sqm-scripts' "$MOCK_FEEDS_LOG"
grep -Fq 'install -p luci luci-base' "$MOCK_FEEDS_LOG"
grep -Fq 'make package/traffic-chart/compile V=s' "$MOCK_MAKE_LOG"
expected_langs=$(find "$ROOT/po" -mindepth 1 -maxdepth 1 -type d ! -name templates | wc -l | tr -d ' ')
actual_langs=$(wc -l < "$MOCK_I18N_LOG" | tr -d ' ')
[ "$actual_langs" = "$expected_langs" ] || { echo "SDK language packages=$actual_langs, want $expected_langs" >&2; exit 1; }
awk -F '\t' -v version="$PKG_VERSION" -v release="$PKG_RELEASE" '
  $1 !~ /^luci-i18n-traffic-chart-/ || $2 != version || $3 != release || $4 != "all" || $5 != "luci-app-traffic-chart" || $6 != "ipk" { exit 1 }
' "$MOCK_I18N_LOG" || { echo "SDK language package metadata/version/format mismatch" >&2; exit 1; }
[ ! -e "$SDK/package/traffic-chart" ] && [ ! -L "$SDK/package/traffic-chart" ]
cmp "$SDK/feeds.conf" "$MOCK/feeds.conf.expected"

# OpenWrt 25.12 SDKs use APK, not IPK. Verify both application packages
# and LuCI translations follow CONFIG_USE_APK, and that the SDK host apk tool
# is passed to the translation packager.
mkdir -p "$SDK/staging_dir/host/bin"
cat > "$SDK/staging_dir/host/bin/apk" <<'APK_EOF'
#!/bin/sh
exit 0
APK_EOF
chmod +x "$SDK/staging_dir/host/bin/apk"
printf 'CONFIG_VERSION_NUMBER="25.12.5"\nCONFIG_USE_APK=y\n' > "$SDK/.config"
export MOCK_PACKAGE_FORMAT=apk MOCK_MAKE_MODE=full BUILD_I18N=1
: > "$MOCK_I18N_LOG"
"$BUILD_SCRIPT" "$SDK"
[ -f "$SDK/bin/packages/mipsel_24.10/base/luci-app-traffic-chart-${PKG_VERSION}-r${PKG_RELEASE}.apk" ]
[ -f "$SDK/bin/packages/mipsel_24.10/base/luci-app-traffic-chart-dns-redirect-${PKG_VERSION}-r${PKG_RELEASE}.apk" ]
[ -z "$(find "$SDK/bin" -type f -name '*.ipk' -print -quit)" ]
awk -F '\t' -v version="$PKG_VERSION" -v release="$PKG_RELEASE" -v apk="$SDK/staging_dir/host/bin/apk" '
  $1 !~ /^luci-i18n-traffic-chart-/ || $2 != version || $3 != release || $4 != "all" || $5 != "luci-app-traffic-chart" || $6 != "apk" || $7 != apk { exit 1 }
' "$MOCK_I18N_LOG" || { echo "OpenWrt 25.12 language package format/host-apk mismatch" >&2; exit 1; }

# The active SDK .config is authoritative. A stale config.seed from a previous
# APK build must not override an explicitly selected IPK configuration.
printf 'CONFIG_VERSION_NUMBER="24.10.6"\n# CONFIG_USE_APK is not set\n' > "$SDK/.config"
printf 'CONFIG_VERSION_NUMBER="25.12.5"\nCONFIG_USE_APK=y\n' > "$SDK/config.seed"
export MOCK_PACKAGE_FORMAT=ipk MOCK_MAKE_MODE=full BUILD_I18N=0
"$BUILD_SCRIPT" "$SDK" >"$MOCK/config-precedence.out"
[ -f "$SDK/bin/packages/mipsel_24.10/base/luci-app-traffic-chart_${PKG_VERSION}-${PKG_RELEASE}_mipsel_24kc.ipk" ]
[ -f "$SDK/bin/packages/mipsel_24.10/base/luci-app-traffic-chart-dns-redirect_${PKG_VERSION}-${PKG_RELEASE}_all.ipk" ]
[ -z "$(find "$SDK/bin" -type f -name '*.apk' -print -quit)" ]
rm -f "$SDK/config.seed"

# Later cases isolate SDK version gating; skip repeat language builds.
export BUILD_I18N=0
# Reject pre-24.10 SDKs before touching feeds or package symlinks.
export MOCK_PACKAGE_FORMAT=ipk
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

# Old IPKs must not satisfy this invocation when make emits nothing.
export MOCK_MAKE_MODE=no-output
if "$BUILD_SCRIPT" "$SDK" >"$MOCK/stale.out" 2>"$MOCK/stale.err"; then
    echo "test-openwrt-sdk-script: accepted stale application IPKs after make emitted no output" >&2
    exit 1
fi
grep -Fq 'no fresh luci-app-traffic-chart ipk package was generated' "$MOCK/stale.err"
[ -z "$(find "$SDK/bin" -type f \( -name 'luci-app-traffic-chart_*.ipk' -o -name 'luci-app-traffic-chart-dns-redirect_*.ipk' \) -print -quit)" ]

# Both packages are required; either one alone is an incomplete release.
export MOCK_MAKE_MODE=main-only
if "$BUILD_SCRIPT" "$SDK" >"$MOCK/main-only.out" 2>"$MOCK/main-only.err"; then
    echo "test-openwrt-sdk-script: accepted application IPK without DNS redirect IPK" >&2
    exit 1
fi
grep -Fq 'no fresh luci-app-traffic-chart-dns-redirect ipk package was generated' "$MOCK/main-only.err"
export MOCK_MAKE_MODE=dns-only
if "$BUILD_SCRIPT" "$SDK" >"$MOCK/dns-only.out" 2>"$MOCK/dns-only.err"; then
    echo "test-openwrt-sdk-script: accepted DNS redirect IPK without application IPK" >&2
    exit 1
fi
grep -Fq 'no fresh luci-app-traffic-chart ipk package was generated' "$MOCK/dns-only.err"
unset MOCK_MAKE_MODE

# A complete subsequent build is still accepted after the negative cases.
"$BUILD_SCRIPT" "$SDK" >/dev/null

echo "test-openwrt-sdk-script: PASS (24.10 IPK and 25.12 APK SDK modes, fresh dual-package validation, matching language-package format, version floor, feed use and cleanup)"
