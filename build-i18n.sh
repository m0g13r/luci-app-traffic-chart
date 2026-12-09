#!/bin/sh
# Build one LuCI translation package per po/<lang> folder, optionally with the main package.
# Requires mkpkg.sh and Python 3. Builds translation packages by default. Set BUILD_MAIN=1
# together with ARCH and BIN to additionally package an already-built daemon. Uses the
# bundled pure-Python LMO compiler; an external LuCI po2lmo binary can be selected with PO2LMO.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"

# Prefer the copy shipped beside this script; fall back to PATH when absent.
if [ -z "${MKPKG:-}" ]; then
    if [ -x "$ROOT/mkpkg.sh" ]; then
        MKPKG="$ROOT/mkpkg.sh"
    else
        MKPKG=mkpkg.sh
    fi
fi
PO2LMO=${PO2LMO:-}
PYTHON=${PYTHON:-python3}
OUT=${OUT:-"$ROOT/dist"}
PACKAGE_FORMAT=${PACKAGE_FORMAT:-all}
BUILD_MAIN=${BUILD_MAIN:-0}

fail() { echo "build-i18n: $*" >&2; exit 1; }

command -v "$MKPKG" >/dev/null 2>&1 || fail "mkpkg.sh not found (put it in PATH or set MKPKG=/path/to/mkpkg.sh)"
case "$PACKAGE_FORMAT" in
    ipk|apk|all) ;;
    *) fail "invalid PACKAGE_FORMAT '$PACKAGE_FORMAT' (use ipk, apk or all)" ;;
esac
case "$BUILD_MAIN" in
    0|1) ;;
    *) fail "invalid BUILD_MAIN '$BUILD_MAIN' (use 0 or 1)" ;;
esac
if [ "$PACKAGE_FORMAT" = all ] && ! command -v "${APK:-apk}" >/dev/null 2>&1; then
    echo "build-i18n: apk-tools 3 not found; building .ipk packages only (set APK=/path/to/apk to also build .apk)" >&2
    PACKAGE_FORMAT=ipk
fi
if [ -n "$PO2LMO" ]; then
    command -v "$PO2LMO" >/dev/null 2>&1 || fail "configured PO2LMO not found: $PO2LMO"
else
    command -v "$PYTHON" >/dev/null 2>&1 || fail "Python 3 not found (set PYTHON=/path/to/python3)"
    [ -f "$ROOT/po2lmo.py" ] || fail "bundled compiler po2lmo.py is missing"
fi
[ -f "$ROOT/package.conf" ] || fail "package.conf is missing"
[ -f "$ROOT/package-i18n.conf" ] || fail "package-i18n.conf is missing"

# Building the application package is optional. When requested, require the
# architecture and an already-built daemon explicitly instead of failing later
# inside mkpkg.sh with a less useful manifest error.
if [ "$BUILD_MAIN" = 1 ]; then
    [ -n "${ARCH:-}" ] && [ "$ARCH" != all ] \
        || fail "BUILD_MAIN=1 requires ARCH=<OpenWrt architecture>"
    main_bin=${BIN:-build/trafficchartd}
    [ -f "$main_bin" ] \
        || fail "BUILD_MAIN=1 requires an existing BIN (default: $main_bin)"
fi

# Reuse the exact version/release of the main package for its translation packages.
# package.conf is a shell fragment by design. Set SRC and CMD=list while reading
# it: the manifest reads VERSION through SRC and validates ARCH for package builds.
SRC=$ROOT
CMD=list
. "$ROOT/package.conf"
PKG_VERSION=${PKG_VERSION:-1.0.0}
PKG_RELEASE=${PKG_RELEASE:-1}

lang_count=0
for langdir in "$ROOT"/po/*; do
    [ -d "$langdir" ] || continue
    [ "${langdir##*/}" = templates ] && continue
    lang_count=$((lang_count + 1))
done
[ "$lang_count" -gt 0 ] || fail "no language folders found under po/"
mkdir -p "$ROOT/build/i18n" "$OUT"

# Build the application package when requested. The multi-architecture and SDK
# drivers already build it separately and set BUILD_MAIN=0 to avoid a duplicate.
if [ "$BUILD_MAIN" = 1 ]; then
    SRC="$ROOT" OUT="$OUT" "$MKPKG" "$PACKAGE_FORMAT"
fi

# Build one standard-named luci-i18n package per language folder.
for langdir in "$ROOT"/po/*; do
    [ -d "$langdir" ] || continue
    [ "${langdir##*/}" = templates ] && continue
    lang=${langdir##*/}
    case "$lang" in
        ''|*[!A-Za-z0-9_-]*) fail "invalid language code in directory name: $lang" ;;
    esac

    # LuCI looks for <catalog>.<code>.lmo with the code lowercased and '_' replaced by '-'
    # (zh-cn, zh-tw, pt-br). Map script/region folder names to LuCI's codes.
    case "$lang" in
        zh_Hans|zh-Hans|zh_CN|zh-CN|zh_cn|zh-cn) luci_lang=zh-cn ;;
        zh_Hant|zh-Hant|zh_TW|zh-TW|zh_tw|zh-tw) luci_lang=zh-tw ;;
        *) luci_lang=$(printf '%s' "$lang" | tr 'A-Z_' 'a-z-') ;;
    esac

    files=
    found=0
    for po in "$langdir"/*.po; do
        [ -f "$po" ] || continue
        found=1
        catalog=$(basename "$po" .po)
        lmo="$ROOT/build/i18n/$catalog.$luci_lang.lmo"
        if [ -n "$PO2LMO" ]; then
            "$PO2LMO" "$po" "$lmo"
        else
            "$PYTHON" "$ROOT/po2lmo.py" "$po" "$lmo"
        fi
        [ -s "$lmo" ] || fail "PO compiler did not produce $lmo"
        files="$files
0644 build/i18n/$catalog.$luci_lang.lmo usr/lib/lua/luci/i18n/$catalog.$luci_lang.lmo"
    done
    [ "$found" = 1 ] || continue

    # Language display name is kept beside the PO files; fall back to the code.
    if [ -f "$langdir/language-name" ]; then
        lang_name=$(cat "$langdir/language-name")
    else
        case "$luci_lang" in
            cs) lang_name='Čeština (Czech)' ;;
            de) lang_name='Deutsch (German)' ;;
            es) lang_name='Español (Spanish)' ;;
            fr) lang_name='Français (French)' ;;
            hu) lang_name='Magyar (Hungarian)' ;;
            it) lang_name='Italiano (Italian)' ;;
            ja) lang_name='日本語 (Japanese)' ;;
            ko) lang_name='한국어 (Korean)' ;;
            nl) lang_name='Nederlands (Dutch)' ;;
            pl) lang_name='Polski (Polish)' ;;
            pt) lang_name='Português (Portuguese)' ;;
            pt-br) lang_name='Português do Brasil (Brazilian Portuguese)' ;;
            ru) lang_name='Русский (Russian)' ;;
            sv) lang_name='Svenska (Swedish)' ;;
            tr) lang_name='Türkçe (Turkish)' ;;
            uk) lang_name='Українська (Ukrainian)' ;;
            zh-cn) lang_name='简体中文 (Simplified Chinese)' ;;
            zh-tw) lang_name='繁體中文 (Traditional Chinese)' ;;
            *) lang_name=$lang ;;
        esac
    fi
    [ -n "$lang_name" ] || fail "empty language-name for $lang"

    # UCI option names use underscores for hyphens, matching LuCI's language registry.
    uci_lang=$(printf '%s' "$luci_lang" | tr '-' '_')
    # Safely quote the translated display name as a shell single-quoted string.
    quoted_name=$(printf "%s" "$lang_name" | sed "s/'/'\\\\''/g")
    postinst=""
    description="LuCI translation for Traffic Chart ($lang_name)"

    PKG_CONF="$ROOT/package-i18n.conf" \
    SRC="$ROOT" OUT="$OUT" \
    PKG_NAME="luci-i18n-traffic-chart-$luci_lang" \
    PKG_VERSION="$PKG_VERSION" PKG_RELEASE="$PKG_RELEASE" \
    ARCH=all DEPENDS=luci-app-traffic-chart SECTION=luci \
    DESCRIPTION="$description" FILES="$files" \
    CONFFILES='' RESTART_SERVICES='' LUCI=1 POSTINST="$postinst" \
    "$MKPKG" "$PACKAGE_FORMAT"

done

echo "Traffic Chart packages built in: $OUT"
