#!/bin/sh
# Validate OpenWrt package dependencies without selecting one board/device.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
RECIPE="$ROOT/openwrt/package/traffic-chart/Makefile"
DEPENDENCIES="$ROOT/openwrt/DEPENDENCIES.md"
TARGETS="$ROOT/openwrt/TARGETS.md"
PACKAGE_README="$ROOT/openwrt/package/traffic-chart/README.md"
OPENWRT_README="$ROOT/openwrt/README.md"
PACKAGING_README="$ROOT/go/packaging/README.md"
SDK_SCRIPT="$ROOT/openwrt/build-sdk.sh"

fail() { echo "verify-openwrt-dependencies: $*" >&2; exit 1; }
[ -f "$RECIPE" ] || fail "missing package recipe"
[ -f "$DEPENDENCIES" ] || fail "missing generic OpenWrt dependency matrix"
[ -f "$TARGETS" ] || fail "missing OpenWrt target architecture matrix"

main_pkg=$(sed -n '/^define Package\/luci-app-traffic-chart$/,/^endef$/p' "$RECIPE")
dns_pkg=$(sed -n '/^define Package\/luci-app-traffic-chart-dns-redirect$/,/^endef$/p' "$RECIPE")
printf '%s\n' "$main_pkg" | grep -Fq 'DEPENDS:=$(GO_ARCH_DEPENDS) +luci-base +sqm-scripts +nftables +kmod-nft-core' \
    || fail "main IPK must use OpenWrt's architecture allowlist and direct dependencies"
if printf '%s\n' "$main_pkg" | grep -Eq '\+rpcd|\+kmod-nf-conntrack|\+kmod-nft-fib|\+kmod-nft-nat|\+golang/host'; then
    fail "transitive, optional or build-only packages leaked into the main runtime dependencies"
fi
printf '%s\n' "$dns_pkg" | grep -Fq 'DEPENDS:=+luci-app-traffic-chart +kmod-nft-fib +kmod-nft-nat' \
    || fail "DNS redirect metapackage must depend on app and optional kernel expressions"

grep -Fq 'PKG_BUILD_DEPENDS:=golang/host' "$RECIPE" \
    || fail "golang/host must remain a build dependency, not a router runtime dependency"
if printf '%s\n' "$main_pkg" | grep -Fq '+golang/host'; then
    fail "golang/host must not be a runtime dependency"
fi

for expected in 'luci-base' 'sqm-scripts' 'nftables' 'kmod-nft-core' 'kmod-nf-conntrack' \
    'kmod-nft-fib' 'kmod-nft-nat' 'GO_ARCH_DEPENDS'; do
    grep -Fq "$expected" "$DEPENDENCIES" "$TARGETS" \
        || fail "generic docs omit $expected"
done
for doc in "$PACKAGE_README" "$OPENWRT_README" "$PACKAGING_README"; do
    grep -Fq 'openwrt/DEPENDENCIES.md' "$doc" \
        || fail "generic dependency matrix is not cross-linked from $doc"
done

# The generic SDK wrapper must use the SDK's own feed configuration and avoid
# board/device/CPU/Kernel ABI restrictions.
[ -x "$SDK_SCRIPT" ] || fail "missing executable generic SDK builder"
grep -Fq './scripts/feeds update packages luci' "$SDK_SCRIPT" \
    || fail "SDK helper must use the supplied SDK's packages and LuCI feeds"
grep -Fq './scripts/feeds install -p packages golang' "$SDK_SCRIPT" \
    || fail "SDK helper must install the OpenWrt Go host toolchain"
grep -Fq './scripts/feeds install -p packages sqm-scripts' "$SDK_SCRIPT" \
    || fail "SDK helper must install sqm-scripts"
grep -Fq './scripts/feeds install -p luci luci-base' "$SDK_SCRIPT" \
    || fail "SDK helper must install luci-base"
if grep -Eiq 'GOARM=7|BOARD=|SUBTARGET=' "$SDK_SCRIPT" "$ROOT/openwrt/package/traffic-chart/go-toolchain.mk"; then
    fail "generic SDK/package build must not constrain a board, device or CPU ABI"
fi

printf '%s\n' 'OpenWrt dependency graph OK (generic direct IPK deps, feed-resolved transitive deps, optional DNS modules, SDK-local feeds, no board/device restriction)'
