#!/bin/sh
# Exercise the real package recipe's Prepare/Compile macros with both OpenWrt
# host-Go layouts and representative generic target architectures.
set -eu
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd)
GO_BIN=${GO:-go}
command -v "$GO_BIN" >/dev/null 2>&1 || { echo "test-openwrt-package-build: Go compiler not found: $GO_BIN" >&2; exit 1; }
command -v make >/dev/null 2>&1 || { echo "test-openwrt-package-build: GNU make is required" >&2; exit 1; }
GO_PATH=$(command -v "$GO_BIN")
GO_PATH=$(CDPATH= cd -- "$(dirname -- "$GO_PATH")" && pwd)/$(basename -- "$GO_PATH")
PKG_VERSION=$(sed -n 's/^PKG_VERSION:=//p' "$ROOT/openwrt/package/traffic-chart/Makefile" | head -n 1)
[ -n "$PKG_VERSION" ] || { echo "test-openwrt-package-build: cannot read PKG_VERSION" >&2; exit 1; }
GO_BUILD_CACHE=$($GO_BIN env GOCACHE)
MOCK=$(mktemp -d "${TMPDIR:-/tmp}/trafficchart-openwrt-mock.XXXXXX")
cleanup() { rm -rf "$MOCK"; }
trap cleanup EXIT HUP INT TERM

mkdir -p "$MOCK/openwrt/include" "$MOCK/openwrt/feeds/packages/lang/golang" \
    "$MOCK/openwrt/package" "$MOCK/staging/lib/go-cross/bin" \
    "$MOCK/staging/lib/go-1.27/bin" "$MOCK/build" "$MOCK/tmp" "$MOCK/dl"
: > "$MOCK/openwrt/rules.mk"
: > "$MOCK/openwrt/include/package.mk"
cat > "$MOCK/openwrt/feeds/packages/lang/golang/golang-values.mk" <<'MAKE_EOF'
GO_OS:=linux
go_arch=$(subst aarch64,arm64,$(subst i386,386,$(subst loongarch64,loong64,$(subst mipsel,mipsle,$(subst mips64el,mips64le,$(subst x86_64,amd64,$(1)))))))
GO_ARCH:=$(call go_arch,$(ARCH))
GO_ARCH_DEPENDS:=@(aarch64||arm||i386||i686||loongarch64||mips||mips64||mips64el||mipsel||riscv64||x86_64)
ifeq ($(GO_ARCH),amd64)
 GO_AMD64:=v1
else ifeq ($(GO_ARCH),386)
 GO_386:=sse2
else ifeq ($(GO_ARCH),arm)
 GO_ARM:=5
else ifneq ($(filter $(GO_ARCH),mips mipsle),)
 GO_MIPS:=softfloat
else ifneq ($(filter $(GO_ARCH),mips64 mips64le),)
 GO_MIPS64:=softfloat
endif
GO_BUILD_CACHE_DIR:=$(TRAFFICCHART_GO_BUILD_CACHE)
GO_MOD_CACHE_DIR:=$(DL_DIR)/go-mod-cache
GO_MOD_ARGS:=-modcacherw
GO_TARGET_SPECTRE_SUPPORTED:=0
MAKE_EOF
ln -s "$ROOT/openwrt/package/traffic-chart" "$MOCK/openwrt/package/traffic-chart"
cat > "$MOCK/go-wrapper" <<'GO_WRAPPER_EOF'
#!/bin/sh
set -eu
: "${TRAFFICCHART_REAL_GO:?}"
: "${TRAFFICCHART_TEST_GO_ENV_LOG:?}"
{
  printf 'GOOS=%s\n' "${GOOS-}"
  printf 'GOARCH=%s\n' "${GOARCH-}"
  printf 'GOARM=%s\n' "${GOARM-}"
  printf 'GOARM64=%s\n' "${GOARM64-}"
  printf 'GOMIPS=%s\n' "${GOMIPS-}"
  printf 'GOMIPS64=%s\n' "${GOMIPS64-}"
} > "$TRAFFICCHART_TEST_GO_ENV_LOG"
exec "$TRAFFICCHART_REAL_GO" "$@"
GO_WRAPPER_EOF
chmod +x "$MOCK/go-wrapper"
ln -s "$MOCK/go-wrapper" "$MOCK/staging/lib/go-cross/bin/go"
ln -s "$MOCK/go-wrapper" "$MOCK/staging/lib/go-1.27/bin/go"

run_layout() {
  layout=$1 host_version=$2 arch=$3 expected_arch=$4
  echo "test-openwrt-package-build: $layout host toolchain, ARCH=$arch -> GOARCH=$expected_arch"
  make --no-print-directory -f "$MOCK/openwrt/package/traffic-chart/Makefile" -f - \
    "TOPDIR=$MOCK/openwrt" "INCLUDE_DIR=$MOCK/openwrt/include" \
    "STAGING_DIR_HOSTPKG=$MOCK/staging" "BUILD_DIR=$MOCK/build" \
    "TMP_DIR=$MOCK/tmp" "DL_DIR=$MOCK/dl" \
    "TRAFFICCHART_GO_BUILD_CACHE=$GO_BUILD_CACHE" "CP=cp -fpR" \
    "GO_HOST_VERSION=$host_version" "ARCH=$arch" \
    "TRAFFICCHART_REAL_GO=$GO_PATH" \
    "TRAFFICCHART_TEST_GO_ENV_LOG=$MOCK/go-env-$layout" \
    GO_TARGET_SPECTRE_SUPPORTED=0 <<'MAKE_EOF'
.PHONY: mock-build
mock-build:
	$(Build/Prepare)
	$(Build/Compile)
MAKE_EOF
  binary="$MOCK/build/luci-app-traffic-chart-$PKG_VERSION/trafficchartd"
  [ -x "$binary" ] || { echo "test-openwrt-package-build: Build/Compile did not produce $binary" >&2; exit 1; }
  grep -Fxq "GOARCH=$expected_arch" "$MOCK/go-env-$layout" || { echo "wrong GOARCH for $arch" >&2; exit 1; }
  mv "$binary" "$MOCK/trafficchartd-$layout"
  rm -rf "$MOCK/build/luci-app-traffic-chart-$PKG_VERSION"
}
run_layout legacy '' x86_64 amd64
run_layout versioned 1.27 arm arm
echo "test-openwrt-package-build: PASS (legacy/versioned OpenWrt host-Go paths and generic target selection; no IPK generated)"
