#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
RECIPE="$ROOT/openwrt/package/traffic-chart/Makefile"
CONFIG="$ROOT/openwrt/trafficchart.config"

fail() {
    echo "verify-openwrt-package: $*" >&2
    exit 1
}

[ -f "$RECIPE" ] || fail "missing OpenWrt package recipe: $RECIPE"
[ -f "$ROOT/go/go.mod" ] || fail "missing Go module"
release_version=$(tr -d '\r\n' < "$ROOT/VERSION")
package_version=$(sed -n 's/^PKG_VERSION:=//p' "$RECIPE" | head -n 1)
[ "$release_version" = "Go$package_version" ] \
    || fail "VERSION ($release_version) and package recipe (Go$package_version) are not aligned"
grep -Fq 'CGO_ENABLED ?= 0' "$ROOT/go/Makefile" \
    || fail "Go builds must default to CGO_ENABLED=0"
[ ! -d "$ROOT/go/vendor" ] || fail "vendoring is not used; the pinned module cache is shared through DL_DIR"
grep -Fxq 'go 1.22' "$ROOT/go/go.mod" \
    || fail "Go module language version must remain compatible with OpenWrt 24.10's Go 1.23 toolchain"
grep -Fq 'GOPROXY=off GOSUMDB=off' "$RECIPE" \
    || fail "package compile must not fetch unpinned modules after preparation"
external_go_imports=$(cd "$ROOT/go" && GOTOOLCHAIN=local GOPROXY=off go list -e -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./... 2>/dev/null | grep -v '^traffic-chart-go/' | sed '/^$/d' | sort -u || true)
[ -z "$external_go_imports" ] || fail "native DPI build must not have external Go module dependencies: $external_go_imports"
if grep -R -n --include='*.go' -E '^[[:space:]]*(import[[:space:]]+)?"C"[[:space:]]*$' "$ROOT/go"; then
    fail "cgo imports are not permitted in the native Go replacement"
fi
grep -Fq 'USE_SOURCE_DIR:=$(TRAFFICCHART_SOURCE_DIR)/go' "$RECIPE" \
    || fail "OpenWrt package must declare the local Go module as USE_SOURCE_DIR"
grep -Fq 'TRAFFICCHART_MAKEFILE:=$(lastword $(MAKEFILE_LIST))' "$RECIPE" \
    || fail "recipe path must be captured before OpenWrt includes mutate MAKEFILE_LIST"
grep -Fq '$(CP) $(USE_SOURCE_DIR)/. $(PKG_BUILD_DIR)/' "$RECIPE" \
    || fail "package source must be copied into an isolated build directory"
grep -Fq 'PKG_LICENSE:=NOASSERTION' "$RECIPE" \
    || fail "unverified project license must not be invented in package metadata"

TOOLCHAIN_MK="$ROOT/openwrt/package/traffic-chart/go-toolchain.mk"
grep -Fq 'include $(TRAFFICCHART_RECIPE_DIR)/go-toolchain.mk' "$RECIPE" \
    || fail "package recipe must include the tested Go toolchain compatibility fragment"
grep -Fq 'TRAFFICCHART_GO_HOST_VERSION_ID:=$(if $(strip $(GO_HOST_VERSION)),$(GO_HOST_VERSION),cross)' "$TOOLCHAIN_MK" \
    || fail "Go host compiler path must support both legacy go-cross and versioned toolchains"
grep -Fq 'lib/go-$(TRAFFICCHART_GO_HOST_VERSION_ID)/bin/go' "$TOOLCHAIN_MK" \
    || fail "Go host compiler path does not use the normalized toolchain id"
grep -Fq 'test -x "$(GO_BIN)"' "$RECIPE" \
    || fail "package build must fail early when the selected Go host compiler is missing"

# Evaluate the exact included fragment for both OpenWrt feed generations.
# OpenWrt 24.10 has no GO_HOST_VERSION and uses go-cross; current feeds expose
# a concrete GO_HOST_VERSION and use a versioned directory.
resolve_go_toolchain() {
    host_version=$1
    target_spectre=$2
    spectre_config=$3
    make --no-print-directory --silent -f - \
        "GO_HOST_VERSION=$host_version" STAGING_DIR_HOSTPKG=/staging \
        "GO_TARGET_SPECTRE_SUPPORTED=$target_spectre" \
        "CONFIG_GOLANG_SPECTRE=$spectre_config" \
        "TOOLCHAIN_MK=$TOOLCHAIN_MK" <<'EOF'
include $(TOOLCHAIN_MK)
.PHONY: print-toolchain
print-toolchain:
	@printf '%s\n%s\n%s\n%s\n' '$(TRAFFICCHART_GO_HOST_VERSION_ID)' '$(GO_BIN)' '$(TRAFFICCHART_GO_GCFLAGS)' '$(TRAFFICCHART_GO_ASMFLAGS)'
EOF
}
legacy_toolchain=$(resolve_go_toolchain '' 1 y)
legacy_expected=$(printf 'cross\n/staging/lib/go-cross/bin/go\n-gcflags "all=-spectre all"\n-asmflags "all=-spectre all"')
[ "$legacy_toolchain" = "$legacy_expected" ] \
    || fail "legacy OpenWrt 24.10 Go toolchain/Spectre resolution is wrong: $legacy_toolchain"
versioned_toolchain=$(resolve_go_toolchain '1.27' 1 y)
versioned_expected=$(printf '1.27\n/staging/lib/go-1.27/bin/go\n-gcflags "all=-spectre all"\n-asmflags "all=-spectre all"')
[ "$versioned_toolchain" = "$versioned_expected" ] \
    || fail "versioned OpenWrt Go toolchain/Spectre resolution is wrong: $versioned_toolchain"
no_spectre_toolchain=$(resolve_go_toolchain '1.27' 0 y)
no_spectre_expected=$(printf '1.27\n/staging/lib/go-1.27/bin/go\n\n')
[ "$no_spectre_toolchain" = "$no_spectre_expected" ] \
    || fail "unsupported targets must not receive Spectre flags: $no_spectre_toolchain"

# Target selection and ABI tuning must come from the active OpenWrt feed,
# never from one board/device. The package is gated by upstream GO_ARCH_DEPENDS.
if grep -Eq '(^|[[:space:]])(BOARD|SUBTARGET)[[:space:]]*[:?+]?=|GOARM:=7' "$TOOLCHAIN_MK"; then
    fail "Go toolchain compatibility fragment contains a board/device-specific ABI override"
fi
[ -f "$ROOT/openwrt/TARGETS.md" ] || fail "missing generic OpenWrt target matrix"
grep -Fq 'DEPENDS:=$(GO_ARCH_DEPENDS)' "$RECIPE" \
    || fail "package must be limited by OpenWrt's GO_ARCH_DEPENDS allowlist"
grep -Fq 'GOARM64' "$RECIPE" || fail "package must pass through GOARM64 when supplied by newer feeds"
grep -Fq 'GORISCV64' "$RECIPE" || fail "package must pass through GORISCV64 when supplied by newer feeds"

grep -Fq '>= 24.10' "$ROOT/openwrt/build-sdk.sh" \
    || fail "SDK wrapper must keep OpenWrt 24.10 as the minimum release"
grep -Fq 'older than the supported baseline 24.10' "$ROOT/openwrt/build-sdk.sh" \
    || fail "SDK wrapper must reject only releases older than 24.10"
if grep -Eq '25\.12|Go 1\.24\.6' "$RECIPE" "$TOOLCHAIN_MK" "$ROOT/openwrt/build-sdk.sh"; then
    fail "package/toolchain scripts must not raise the OpenWrt 24.10 minimum"
fi
[ -s "$ROOT/openwrt/JA4S-LICENSE-NOTICE.txt" ] || fail "missing JA4S third-party license notice"
grep -Fq 'JA4S-LICENSE-NOTICE.txt' "$RECIPE" || fail "main package must install the JA4S license notice"
[ -s "$ROOT/openwrt/NDPI-DESIGN-REFERENCE-NOTICE.txt" ] || fail "missing nDPI design-reference notice"
grep -Fq 'NDPI-DESIGN-REFERENCE-NOTICE.txt' "$RECIPE" || fail "main package must install the nDPI design-reference notice"

main_pkg=$(sed -n '/^define Package\/luci-app-traffic-chart$/,/^endef$/p' "$RECIPE")
dns_pkg=$(sed -n '/^define Package\/luci-app-traffic-chart-dns-redirect$/,/^endef$/p' "$RECIPE")

printf '%s\n' "$main_pkg" | grep -Fq 'DEPENDS:=$(GO_ARCH_DEPENDS) +luci-base +sqm-scripts +kmod-nft-core' \
    || fail "main package must depend on LuCI, SQM framework and nftables core"
if printf '%s\n' "$main_pkg" | grep -Eq '\+rpcd|\+kmod-nf-conntrack'; then
    fail "rpcd and kmod-nf-conntrack are transitive dependencies and must not be repeated"
fi
for optional_module in kmod-nft-fib kmod-nft-nat; do
    if printf '%s\n' "$main_pkg" | grep -Fq "$optional_module"; then
        fail "$optional_module must remain optional for the base package"
    fi
done
printf '%s\n' "$dns_pkg" | grep -Fq 'DEPENDS:=+luci-app-traffic-chart +kmod-nft-fib +kmod-nft-nat' \
    || fail "DNS redirect metapackage must pull kmod-nft-fib and kmod-nft-nat"
if grep -Eiq 'tcpdump|libpcap|libndpi' "$RECIPE"; then
    fail "native DPI replacement must not add tcpdump/libpcap/libndpi package dependencies"
fi
if grep -REq 'exec\.(Command|LookPath)\("tcpdump"|exec\.Command\([^)]*"tcpdump"' "$ROOT/go"; then
    fail "Go packet capture must use the native AF_PACKET implementation"
fi

DOMAIN_UPDATER="$ROOT/go/internal/traffic/domains_update.go"
grep -Fq '"encoding/json"' "$DOMAIN_UPDATER" \
    || fail "GitHub release metadata must be parsed with encoding/json"
grep -Fq '"crypto/sha256"' "$DOMAIN_UPDATER" \
    || fail "domain-list checksums must use crypto/sha256"
if grep -Eq 'exec\.(Command|LookPath)\("jsonfilter"|exec\.(Command|LookPath)\("sha256sum"|sha256sum \"\$1' "$DOMAIN_UPDATER"; then
    fail "Go domain updater must not require jsonfilter or sha256sum/awk applets"
fi

# Protect the safe default: installing the optional module bundle must not
# silently enable a traffic interception policy.
grep -Fq "option dns_redirect '0'" "$CONFIG" \
    || fail "DNS redirect must remain disabled in the default UCI config"

for required in \
    '$(INSTALL_BIN) $(PKG_BUILD_DIR)/trafficchartd' \
    'openwrt/trafficchart.config' \
    'openwrt/trafficchart.sysctl' \
    'openwrt/nss-trafficchart.qos' \
    'openwrt/nss-trafficchart.qos.help' \
    'openwrt/luci-app-traffic-chart.json' \
    'openwrt/traffic_chart.js' \
    'openwrt/trafficchart_config.js' \
    'openwrt/luci-app-traffic-chart_menu.json'; do
    grep -Fq "$required" "$RECIPE" || fail "package recipe omits $required"
done

"$SCRIPT_DIR/verify-openwrt-dependencies.sh"
echo "OpenWrt package recipe OK (Go442, stdlib-only offline build, feed-selected GOARCH/ABI, legacy/versioned host-Go paths, Spectre flags, runtime dependencies, optional DNS-kernel split, safe DNS default, license disclosures, install payload)"
