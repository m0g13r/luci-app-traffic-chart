#!/bin/sh
# Build Traffic Chart packages with any matching OpenWrt SDK >= 24.10 (IPK or APK).
# Set BUILD_I18N=0 to skip the standalone LuCI language packages.
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
SDK=${1:-${OPENWRT_SDK:-}}
BUILD_I18N=${BUILD_I18N:-1}
I18N_OUT=${I18N_OUT:-"$ROOT/dist"}
MKPKG=${MKPKG:-"$ROOT/mkpkg.sh"}

fail() {
    echo "openwrt-sdk-build: $*" >&2
    exit 1
}

[ -n "$SDK" ] || fail "usage: $0 /path/to/extracted-openwrt-sdk (or set OPENWRT_SDK)"
case "$BUILD_I18N" in 0|1) ;; *) fail "BUILD_I18N must be 0 or 1" ;; esac
[ -d "$SDK" ] || fail "SDK directory not found: $SDK"
SDK=$(CDPATH= cd -- "$SDK" && pwd)
[ -f "$SDK/include/toplevel.mk" ] || fail "missing include/toplevel.mk; this is not an OpenWrt SDK"
[ -x "$SDK/scripts/feeds" ] || fail "missing executable scripts/feeds"
[ -f "$SDK/include/version.mk" ] || fail "missing include/version.mk"

SDK_VERSION=
for config in "$SDK/.config" "$SDK/config.seed" "$SDK/config.buildinfo"; do
    [ -f "$config" ] || continue
    SDK_VERSION=$(sed -n 's/^CONFIG_VERSION_NUMBER="\([^"]*\)"$/\1/p' "$config" | head -n 1)
    [ -n "$SDK_VERSION" ] && break
done
[ -n "$SDK_VERSION" ] || fail "cannot read CONFIG_VERSION_NUMBER from SDK .config/config.seed/config.buildinfo"

# OpenWrt 25.12 switched package output from IPK/opkg to APK. Detect the
# package manager from the active SDK configuration, not from its release
# string or stale seed/buildinfo files: make uses .config when it exists.
SDK_USE_APK=0
SDK_FORMAT_CONFIG=
for config in "$SDK/.config" "$SDK/config.seed" "$SDK/config.buildinfo"; do
    [ -f "$config" ] || continue
    SDK_FORMAT_CONFIG=$config
    break
done
if [ -n "$SDK_FORMAT_CONFIG" ] && grep -Eq '^CONFIG_USE_APK=(y|1)$' "$SDK_FORMAT_CONFIG"; then
    SDK_USE_APK=1
fi
PACKAGE_FORMAT=ipk
if [ "$SDK_USE_APK" = 1 ]; then
    PACKAGE_FORMAT=apk
    SDK_APK="$SDK/staging_dir/host/bin/apk"
    [ -x "$SDK_APK" ] || fail "SDK enables CONFIG_USE_APK but host apk tool is missing: $SDK_APK"
fi
case "$SDK_VERSION" in
    SNAPSHOT|snapshot) ;;
    *.*)
        awk -F. -v v="$SDK_VERSION" 'BEGIN { if (split(v,a,".") < 2 || a[1] !~ /^[0-9]+$/ || match(a[2], /^[0-9]+/) == 0) exit 2; if (a[1] > 24 || (a[1] == 24 && substr(a[2],1,2) >= 10)) exit 0; exit 1 }' \
            || fail "OpenWrt SDK $SDK_VERSION is older than the supported baseline 24.10"
        ;;
    *) fail "cannot compare SDK version '$SDK_VERSION' with minimum 24.10" ;;
esac

mkdir -p "$SDK/package"
PACKAGE_LINK="$SDK/package/traffic-chart"
if [ -e "$PACKAGE_LINK" ] || [ -L "$PACKAGE_LINK" ]; then
    fail "$PACKAGE_LINK already exists; remove it or use a clean SDK copy"
fi
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/trafficchart-openwrt-sdk.XXXXXX")
cleanup() {
    rm -f "$PACKAGE_LINK"
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT HUP INT TERM

# Preserve and use the SDK's own feeds.conf/feeds.conf.default. Those feed
# branches must match the SDK/firmware release; this script never replaces or
# pins them to one board or release commit.
(cd "$SDK" && ./scripts/feeds update packages luci)
[ -f "$SDK/feeds/packages/lang/golang/golang-values.mk" ] \
    || fail "packages feed has no lang/golang/golang-values.mk"
(cd "$SDK" && ./scripts/feeds install -p packages golang)
(cd "$SDK" && ./scripts/feeds install -p packages sqm-scripts)
(cd "$SDK" && ./scripts/feeds install -p luci luci-base)

ln -s "$ROOT/openwrt/package/traffic-chart" "$PACKAGE_LINK"
# Do not let packages from an earlier SDK build satisfy this invocation's
# artifact check. Remove both formats so changing SDKs in a reused workspace
# cannot leave stale IPKs/APKs that mask a broken or incomplete build.
mkdir -p "$SDK/bin"
find "$SDK/bin" -type f \
    \( -name 'luci-app-traffic-chart_*.ipk' \
    -o -name 'luci-app-traffic-chart-dns-redirect_*.ipk' \
    -o -name 'luci-app-traffic-chart-*.apk' \) \
    -exec rm -f {} +

echo "openwrt-sdk-build: compiling for SDK $SDK_VERSION ($PACKAGE_FORMAT); target and ABI are taken from this SDK configuration"
(cd "$SDK" && make package/traffic-chart/compile V=s)

if [ "$SDK_USE_APK" = 1 ]; then
    APP_PACKAGE=$(find "$SDK/bin" -type f -name 'luci-app-traffic-chart-*.apk' ! -name 'luci-app-traffic-chart-dns-redirect-*.apk' -print -quit)
    DNS_REDIRECT_PACKAGE=$(find "$SDK/bin" -type f -name 'luci-app-traffic-chart-dns-redirect-*.apk' -print -quit)
else
    APP_PACKAGE=$(find "$SDK/bin" -type f -name 'luci-app-traffic-chart_*.ipk' -print -quit)
    DNS_REDIRECT_PACKAGE=$(find "$SDK/bin" -type f -name 'luci-app-traffic-chart-dns-redirect_*.ipk' -print -quit)
fi
[ -n "$APP_PACKAGE" ] || fail "compile returned success but no fresh luci-app-traffic-chart $PACKAGE_FORMAT package was generated under $SDK/bin"
[ -n "$DNS_REDIRECT_PACKAGE" ] || fail "compile returned success but no fresh luci-app-traffic-chart-dns-redirect $PACKAGE_FORMAT package was generated under $SDK/bin"
echo "openwrt-sdk-build: $APP_PACKAGE"
echo "openwrt-sdk-build: $DNS_REDIRECT_PACKAGE"

# The application recipe uses package.mk rather than luci.mk, so LuCI's
# automatic PO subpackage machinery is not active here. Build the standard
# luci-i18n-traffic-chart-* packages explicitly with the same VERSION.
I18N_LABEL=
if [ "$BUILD_I18N" = 1 ]; then
    I18N_LABEL=", LuCI language"
    echo "openwrt-sdk-build: building LuCI language packages (ARCH=all, $PACKAGE_FORMAT)"
    if [ "$SDK_USE_APK" = 1 ]; then
        BUILD_MAIN=0 MKPKG="$MKPKG" OUT="$I18N_OUT" \
            APK="$SDK_APK" PACKAGE_FORMAT=apk "$ROOT/build-i18n.sh"
    else
        BUILD_MAIN=0 MKPKG="$MKPKG" OUT="$I18N_OUT" PACKAGE_FORMAT=ipk \
            "$ROOT/build-i18n.sh"
    fi
fi

echo "openwrt-sdk-build: PASS (application and DNS-redirect $PACKAGE_FORMAT packages${I18N_LABEL}; no device/live-kernel test implied)"
