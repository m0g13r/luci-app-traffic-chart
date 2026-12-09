#!/bin/sh
# build-all.sh - baut trafficchartd fuer alle OpenWrt-Architekturen und packt je Architektur
# ein .ipk und ein .apk (ueber mkpkg.sh), plus das Meta-Paket fuer die DNS-Umleitung.
#
# Aufruf (im Projektordner, neben VERSION, go/ und openwrt/):
#   ./build-all.sh                      alle Architekturen, ipk + apk
#   ./build-all.sh mipsel_24kc x86_64   nur diese OpenWrt-Architekturen
#   ./build-all.sh list                 Architekturtabelle anzeigen
#   FORMATS=ipk ./build-all.sh          nur .ipk (ipk|apk|all, Standard: all)
#   BUILD_I18N=0 ./build-all.sh         Sprachpakete nicht mitbauen
#
# Ergebnis: build/bin/<variante>/trafficchartd (Binaries) und dist/* (App-, Meta- und Sprachpakete)
# Benoetigt: go (>= 1.22), sh, tar, gzip; fuer .apk zusaetzlich apk-tools 3 (APK=...)
# und fakeroot. Ohne apk-Binary werden nur .ipk gebaut.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
MKPKG="${MKPKG:-$HERE/mkpkg.sh}"
BUILD="${BUILD:-$HERE/build}"
DIST="${DIST:-$HERE/dist}"
FORMATS="${FORMATS:-all}"
BUILD_I18N="${BUILD_I18N:-1}"
LDFLAGS="-s -w"
export APK="${APK:-apk}"

# OpenWrt-Architektur | GOARCH | Go-ABI-Variable (- = keine)
# Quelle der Zuordnung: lang/golang/golang-values.mk (GOARM nach FPU, GOMIPS nach HAS_FPU, ...)
TARGETS="
aarch64_cortex-a53         arm64     -
aarch64_cortex-a72         arm64     -
aarch64_cortex-a76         arm64     -
aarch64_generic            arm64     -
arm_arm926ej-s             arm       GOARM=5
arm_fa526                  arm       GOARM=5
arm_xscale                 arm       GOARM=5
arm_mpcore                 arm       GOARM=5
arm_cortex-a7              arm       GOARM=5
arm_cortex-a9              arm       GOARM=5
arm_arm1176jzf-s_vfp       arm       GOARM=6
arm_cortex-a5_vfpv4        arm       GOARM=7
arm_cortex-a7_vfpv4        arm       GOARM=7
arm_cortex-a7_neon-vfpv4   arm       GOARM=7
arm_cortex-a8_vfpv3        arm       GOARM=7
arm_cortex-a9_neon         arm       GOARM=7
arm_cortex-a9_vfpv3-d16    arm       GOARM=7
arm_cortex-a15_neon-vfpv4  arm       GOARM=7
mips_24kc                  mips      GOMIPS=softfloat
mips_4kec                  mips      GOMIPS=softfloat
mips_mips32                mips      GOMIPS=softfloat
mipsel_24kc                mipsle    GOMIPS=softfloat
mipsel_74kc                mipsle    GOMIPS=softfloat
mipsel_mips32              mipsle    GOMIPS=softfloat
mipsel_24kc_24kf           mipsle    GOMIPS=hardfloat
mips64_mips64r2            mips64    GOMIPS64=hardfloat
mips64_octeonplus          mips64    GOMIPS64=hardfloat
mips64el_mips64r2          mips64le  GOMIPS64=hardfloat
i386_pentium4              386       GO386=sse2
i386_pentium-mmx           386       GO386=softfloat
x86_64                     amd64     GOAMD64=v1
riscv64_riscv64            riscv64   -
loongarch64_generic        loong64   -
"

die() { echo "build-all: $*" >&2; exit 1; }

case "${1:-}" in
    list)
        printf '%-28s %-9s %s\n' "OpenWrt-Arch" "GOARCH" "ABI"
        echo "$TARGETS" | while read -r a g x; do [ -z "$a" ] || printf '%-28s %-9s %s\n' "$a" "$g" "$x"; done
        exit 0 ;;
esac
case "$FORMATS" in ipk|apk|all) ;; *) die "FORMATS must be ipk, apk or all" ;; esac
case "$BUILD_I18N" in 0|1) ;; *) die "BUILD_I18N must be 0 or 1" ;; esac

command -v go >/dev/null 2>&1 || die "go not found in PATH"
[ -f "$HERE/go/go.mod" ] || die "go/go.mod not found - run this script in the project folder"
[ -f "$MKPKG" ] || die "mkpkg.sh not found: $MKPKG"

if [ "$FORMATS" != ipk ] && ! command -v "$APK" >/dev/null 2>&1; then
    echo "[WARN] apk binary '$APK' not found - building .ipk only (APK=/path/to/apk)"
    FORMATS=ipk
fi

# Ausgewaehlte Architekturen (Standard: alle)
WANT=" $* "
selected() { [ "$WANT" = "  " ] || case "$WANT" in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
for w in "$@"; do
    echo "$TARGETS" | awk '{print $1}' | grep -qx "$w" || die "unknown architecture '$w' (see: $0 list)"
done

# Quellbaum: seit Go429 gibt es keine Drittanbieter-Module und keinen Patch-Schritt mehr
# (prepare-hardened-libinjection.sh existiert nicht mehr). Das Original bleibt unberuehrt.
WORK="$BUILD/src"
echo "[PREP] copy sources to $WORK"
rm -rf "$WORK"
mkdir -p "$WORK"
cp -a "$HERE/go/." "$WORK/"

# Ein Binary pro eindeutiger GOARCH/ABI-Kombination; mehrere OpenWrt-Archs teilen sich eines.
build_bin() {
    variant="$1"; goarch="$2"; abi="$3"
    dest="$BUILD/bin/$variant/trafficchartd"
    # Reuse a binary only within this build-all invocation. Persistent BUILD
    # directories may outlive source changes, so an existing file alone is
    # not evidence that the cached binary matches the copied source tree.
    case "$BUILT_VARIANTS" in
        *" $variant "*) return 0 ;;
    esac
    mkdir -p "$BUILD/bin/$variant"
    echo "[GO]   $variant (linux/$goarch ${abi})"
    extra=; [ "$abi" = - ] || extra=$abi
    (
        cd "$WORK"
        # shellcheck disable=SC2086
        env $extra CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off \
            go build -trimpath -buildvcs=false -ldflags="$LDFLAGS" -o "$dest" ./cmd/trafficchartd
    ) || { rm -f "$dest"; return 1; }
    BUILT_VARIANTS="$BUILT_VARIANTS$variant "
}

mkdir -p "$DIST"
fail=0
echo "$TARGETS" | {
    # This variable deliberately lives in the same subshell as the target
    # loop so build_bin can share one compile among ABI-equivalent selectors.
    BUILT_VARIANTS=" "
    while read -r arch goarch abi; do
        [ -n "$arch" ] || continue
        selected "$arch" || continue
        variant=$goarch; [ "$abi" = - ] || variant="$goarch-${abi#*=}"
        if build_bin "$variant" "$goarch" "$abi"; then
            if SRC="$HERE" OUT="$DIST" ARCH="$arch" BIN="$BUILD/bin/$variant/trafficchartd" \
                    sh "$MKPKG" "$FORMATS"; then
                echo "[OK]   $arch"
            else
                echo "[FAIL] $arch (package)"; fail=1
            fi
        else
            echo "[FAIL] $arch (go build)"; fail=1
        fi
    done
    exit $fail
} || fail=1

# Meta-Paket (arch all, leer): zieht kmod-nft-fib/-nat fuer die optionale DNS-Umleitung nach
echo "[META] luci-app-traffic-chart-dns-redirect"
SRC="$HERE" OUT="$DIST" ARCH=all PKG_CONF="$HERE/package-dns-redirect.conf" \
    sh "$MKPKG" "$FORMATS" || fail=1

# Build each LuCI language package once (ARCH=all), after the architecture-
# specific application packages. build-i18n reuses VERSION/package.conf and
# therefore emits the exact same version/release as the main application.
if [ "$BUILD_I18N" = 1 ]; then
    if [ "$fail" -eq 0 ]; then
        echo "[I18N] LuCI language packages"
        BUILD_MAIN=0 MKPKG="$MKPKG" OUT="$DIST" PACKAGE_FORMAT="$FORMATS" \
            "$HERE/build-i18n.sh" || fail=1
    else
        echo "[I18N] skipped because an earlier package build failed"
    fi
fi

echo ""
if [ "$fail" -eq 0 ]; then echo "Builds abgeschlossen. Inhalt von $DIST/:"; else echo "Builds mit Fehlern. Inhalt von $DIST/:"; fi
ls -lh "$DIST"
exit "$fail"
