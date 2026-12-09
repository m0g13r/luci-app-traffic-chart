#!/bin/sh
# mkpkg.sh - builds an OpenWrt package as .ipk (opkg) and .apk (apk-tools 3) from a
# folder of plain files (scripts and/or a prebuilt per-architecture binary such as a
# cross-compiled Go daemon, see build-all.sh), without the OpenWrt SDK. What goes into the package is
# described by a manifest, package.conf, next to the files (create one with
# "mkpkg.sh init"). Both formats are assembled the way OpenWrt's own build system does
# it (include/package-pack.mk, scripts/ipkg-build): init scripts are enabled and started
# on install, stopped on removal, files listed as CONFFILES survive an upgrade.
#
# Usage (run in the project folder, or set SRC=...):
#   mkpkg.sh [ipk|apk|all]   build (default: all) into ./dist
#   mkpkg.sh list            show what would be packaged, build nothing
#   mkpkg.sh init            write a package.conf template into the current folder
#   mkpkg.sh keygen          print how to create a signing key for .apk
#
# Needs: sh, tar, gzip, find, sha256sum (GNU userland). For .apk also the "apk" binary
# of apk-tools 3 (APK=/path/to/apk) and, unless run as root, "fakeroot" (apk records
# the owner of the files, which must be root).
#
# Environment (all optional; every setting of package.conf can also be given here,
# environment wins because the manifest uses ${VAR:-default}):
#   SRC   folder with package.conf and the files   (default: current folder, else this script's folder)
#   ARCH  OpenWrt package architecture, e.g. aarch64_cortex-a53 (as shown by "opkg print-architecture"
#         on the router); "all" only for packages without binaries
#   OUT   output folder                             (default: ./dist)
#   PKG_CONF   manifest file                        (default: $SRC/package.conf)
#   APK   path of the apk binary                    (default: apk from PATH)
#   SIGN_KEY   private key (PEM): signs the .apk; unsigned needs "apk add --allow-untrusted"
#   SOURCE_DATE_EPOCH   timestamp inside the packages (default: newest file in SRC)

set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
APK=${APK:-apk}
SIGN_KEY=${SIGN_KEY:-}
OUT=${OUT:-$PWD/dist}

die() { echo "mkpkg: $*" >&2; exit 1; }

CMD=${1:-all}
case "$CMD" in
    ipk|apk|all|list) ;;
    keygen)
        cat <<'EOF'
# signing key for .apk packages (P-256, like OpenWrt's own build key):
openssl ecparam -name prime256v1 -genkey -noout -out mykey.pem
openssl ec -in mykey.pem -pubout -out mykey.pub
# build with:      SIGN_KEY=mykey.pem mkpkg.sh apk
# on the router:   copy mykey.pub to /etc/apk/keys/   (then no --allow-untrusted)
EOF
        exit 0 ;;
    init)
        [ ! -e package.conf ] || die "package.conf exists already"
        cat > package.conf <<'EOF'
# package.conf - manifest for mkpkg.sh (a shell fragment; the environment overrides it)

PKG_NAME=${PKG_NAME:-my-package}          # a-z 0-9 . + -
PKG_VERSION=${PKG_VERSION:-1.0.0}
PKG_RELEASE=${PKG_RELEASE:-1}             # -> version 1.0.0-r1
ARCH=${ARCH:-all}                         # "all" = scripts only; else e.g. aarch64_cortex-a53
DEPENDS=${DEPENDS:-""}                    # space separated package names (libc is added for .ipk)
MAINTAINER=${MAINTAINER:-"Your Name <you@example.org>"}
LICENSE=${LICENSE:-GPL-2.0-only}
URL=${URL:-}
SECTION=${SECTION:-utils}
DESCRIPTION=${DESCRIPTION:-"One line about the package"}

# One entry per line:  <mode> <file in this folder> <path on the router>
# A leading "?" on the mode makes the file optional (skipped if it does not exist).
FILES="
0755 my-daemon      usr/bin/my-daemon
0755 my-daemon.init etc/init.d/my-daemon
0600 my-daemon.conf etc/config/my-daemon
"

# A whole folder tree (modes kept), copied on top of FILES; e.g. TREE=files
TREE=

# Files a user may edit: kept on upgrade / removal (absolute paths, must be in the package)
CONFFILES="/etc/config/my-daemon"

# init scripts (names in /etc/init.d) that are restarted after installation
# and upgrade. On first install, OpenWrt's default_postinst also enables+starts
# init scripts belonging to this package; RESTART_SERVICES additionally ensures
# that all explicitly listed services are restarted after installation/upgrade.
RESTART_SERVICES="my-daemon"

# 1 = LuCI app: clear the LuCI caches and reload rpcd on install (new ACL / menu / rpc script)
LUCI=0

# Extra shell code, run after the automatic steps on install / before them on removal.
# Skipped while building an image (IPKG_INSTROOT set), so only touch the running system.
POSTINST=
PRERM=

# Optional check run in this folder before building; a non-zero exit stops the build
CHECK=
EOF
        echo "wrote package.conf - edit it, then run: mkpkg.sh list"
        exit 0 ;;
    *) die "usage: $0 [ipk|apk|all|list|init|keygen]" ;;
esac

# ---------------------------------------------------------------- manifest
if [ -z "${SRC:-}" ]; then
    if [ -f "$PWD/package.conf" ]; then SRC=$PWD
    elif [ -f "$HERE/package.conf" ]; then SRC=$HERE
    else SRC=$PWD; fi
fi
PKG_CONF=${PKG_CONF:-$SRC/package.conf}
[ -f "$PKG_CONF" ] || die "no manifest at $PKG_CONF - create one with: $0 init"

PKG_NAME=${PKG_NAME:-}; PKG_VERSION=${PKG_VERSION:-}; PKG_RELEASE=${PKG_RELEASE:-}
ARCH=${ARCH:-}; DEPENDS=${DEPENDS:-}; MAINTAINER=${MAINTAINER:-}; LICENSE=${LICENSE:-}
URL=${URL:-}; SECTION=${SECTION:-}; DESCRIPTION=${DESCRIPTION:-}
FILES=${FILES:-}; LINKS=${LINKS:-}; ALLOW_EMPTY=${ALLOW_EMPTY:-0}; TREE=${TREE:-}; CONFFILES=${CONFFILES:-}; RESTART_SERVICES=${RESTART_SERVICES:-}
LUCI=${LUCI:-0}; POSTINST=${POSTINST:-}; PRERM=${PRERM:-}; CHECK=${CHECK:-}
# shellcheck disable=SC1090
. "$PKG_CONF" || :

[ -n "$PKG_NAME" ] || die "PKG_NAME is empty"
echo "$PKG_NAME" | grep -q '[^a-zA-Z0-9_.+-]' && die "PKG_NAME '$PKG_NAME' contains illegal characters (allowed: a-z 0-9 . + - _)"
PKG_VERSION=${PKG_VERSION:-1.0.0}
PKG_RELEASE=${PKG_RELEASE:-1}
ARCH=${ARCH:-all}
LICENSE=${LICENSE:-unknown}
SECTION=${SECTION:-utils}
DESCRIPTION=${DESCRIPTION:-$PKG_NAME}
MAINTAINER=${MAINTAINER:-unknown <unknown@localhost>}
VERSION="${PKG_VERSION}-r${PKG_RELEASE}"
if [ "$ARCH" = "all" ]; then APK_ARCH=noarch; else APK_ARCH=$ARCH; fi

[ -d "$SRC" ] || die "SRC folder does not exist: $SRC"
cd "$SRC"

# ---------------------------------------------------------------- stage the package tree
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(find "$SRC" -maxdepth 1 -type f -printf '%T@\n' | sort -n | tail -1 | cut -d. -f1)
fi
export SOURCE_DATE_EPOCH

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT INT TERM
ROOT=$STAGE/root
mkdir -p "$ROOT"

if [ -n "$CHECK" ]; then
    sh -c "$CHECK" || die "CHECK failed: $CHECK"
fi

nfiles=0
if [ -n "$TREE" ]; then
    [ -d "$SRC/$TREE" ] || die "TREE folder not found: $SRC/$TREE"
    cp -a "$SRC/$TREE/." "$ROOT/"
    nfiles=1
fi
while read -r mode src dst _rest; do
    case "$mode" in ''|'#'*) continue ;; esac
    optional=0
    case "$mode" in \?*) optional=1; mode=${mode#\?} ;; esac
    case "$mode" in [0-7][0-7][0-7]|0[0-7][0-7][0-7]) ;; *) die "FILES: bad mode '$mode' (use e.g. 0755)" ;; esac
    [ -n "$src" ] && [ -n "$dst" ] || die "FILES: need '<mode> <file> <path on the router>', got: $mode $src $dst"
    dst=${dst#/}
    case "$dst" in *..*) die "FILES: '..' not allowed in $dst" ;; esac
    # relative source paths are taken from SRC, absolute ones (e.g. a build output) as given
    case "$src" in /*) srcpath=$src ;; *) srcpath=$SRC/$src ;; esac
    if [ ! -f "$srcpath" ]; then
        [ "$optional" = 1 ] && { echo "mkpkg: note: optional file $src not found - skipped" >&2; continue; }
        die "FILES: missing file $srcpath"
    fi
    mkdir -p "$ROOT/$(dirname "$dst")"
    cp "$srcpath" "$ROOT/$dst"
    chmod "$mode" "$ROOT/$dst"
    nfiles=$((nfiles + 1))
    # syntax check of shell scripts and JSON (binaries are never read as text)
    first=
    [ "$(head -c 2 "$srcpath" 2>/dev/null)" != '#!' ] || first=$(head -n1 "$srcpath")
    case "$first" in
        '#!'*/sh*|'#!'*/ash*|'#!'*rc.common*) sh -n "$srcpath" || die "syntax error in $src" ;;
        '#!'*bash*) command -v bash >/dev/null 2>&1 && { bash -n "$srcpath" || die "syntax error in $src"; } ;;
    esac
    case "$src" in *.json)
        command -v python3 >/dev/null 2>&1 && { python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$srcpath" || die "invalid JSON: $src"; } ;;
    esac
done <<EOF
$FILES
EOF
# symbolic links, one per line: <link target, stored as written> <link path on the router>
while read -r target lnk _rest; do
    case "$target" in ''|'#'*) continue ;; esac
    [ -n "$lnk" ] || die "LINKS: need '<target> <link path on the router>', got: $target"
    lnk=${lnk#/}
    case "$lnk" in *..*) die "LINKS: '..' not allowed in $lnk" ;; esac
    mkdir -p "$ROOT/$(dirname "$lnk")"
    ln -sfn "$target" "$ROOT/$lnk"
    nfiles=$((nfiles + 1))
done <<EOF
$LINKS
EOF
if [ "$nfiles" -eq 0 ] && [ "$ALLOW_EMPTY" != 1 ]; then
    die "nothing to package: FILES, LINKS and TREE are empty (ALLOW_EMPTY=1 for a pure meta package)"
fi
find "$ROOT" -type d -exec chmod 0755 {} +

for f in $CONFFILES; do
    [ -f "$ROOT$f" ] || die "CONFFILES: $f is not part of the package"
done
for s in $RESTART_SERVICES; do
    [ -f "$ROOT/etc/init.d/$s" ] || echo "mkpkg: warning: RESTART_SERVICES: /etc/init.d/$s is not part of the package" >&2
done

if [ "$CMD" = "list" ]; then
    echo "package  : $PKG_NAME $VERSION ($ARCH)"
    echo "depends  : ${DEPENDS:-none}"
    echo "conffiles: ${CONFFILES:-none}"
    echo "restart  : ${RESTART_SERVICES:-none} (on install/upgrade)     luci: $LUCI"
    echo "files:"
    (cd "$ROOT" && find . -type f -printf '  %m %6s  /%P\n' | LC_ALL=C sort -k3)
    (cd "$ROOT" && find . -type l -printf '  link         /%P -> %l\n' | LC_ALL=C sort -k3)
    exit 0
fi
mkdir -p "$OUT"

# ---------------------------------------------------------------- maintainer script parts
# OpenWrt's default_postinst / default_prerm (base-files /lib/functions.sh) already
# enable+start / stop+disable every /etc/init.d script of the package. This generates
# what a package adds on top (opkg: postinst-pkg / prerm-pkg, apk: appended to the script).
{
    body=
    if [ "$LUCI" = "1" ]; then
        body='	rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
	rm -rf /tmp/luci-modulecache/
	killall -HUP rpcd 2>/dev/null
'
    fi
    if [ -n "$POSTINST" ]; then
        body="$body$(printf '%s\n' "$POSTINST" | sed 's/^/\t/')
"
    fi
    for s in $RESTART_SERVICES; do
        body="$body	[ -x /etc/init.d/$s ] && /etc/init.d/$s restart
"
    done
    if [ -n "$body" ]; then
        printf '[ -n "${IPKG_INSTROOT}" ] || {\n%s\texit 0\n}\n' "$body"
    fi
} > "$STAGE/postinst-pkg"
printf '%s' "$PRERM" > "$STAGE/prerm-pkg"
[ -s "$STAGE/prerm-pkg" ] && echo >> "$STAGE/prerm-pkg"

# ------------------------------------------------------------------------ .ipk
build_ipk() {
    C=$STAGE/ipk-control
    D=$STAGE/ipk-out
    mkdir -p "$C" "$D"
    TARFLAGS="--format=gnu --numeric-owner --owner=0 --group=0 --sort=name --mtime=@$SOURCE_DATE_EPOCH"

    (cd "$ROOT" && tar $TARFLAGS -cf - . | gzip -n -9 > "$D/data.tar.gz")
    isize=$(zcat "$D/data.tar.gz" | wc -c)

    deps="libc"
    for d in $DEPENDS; do deps="$deps, $d"; done
    {
        echo "Package: $PKG_NAME"
        echo "Version: $VERSION"
        echo "Depends: $deps"
        echo "Source: $PKG_NAME"
        echo "SourceName: $PKG_NAME"
        echo "License: $LICENSE"
        echo "Section: $SECTION"
        echo "Maintainer: $MAINTAINER"
        echo "Architecture: $ARCH"
        echo "Installed-Size: $isize"
        [ -z "$URL" ] || echo "Homepage: $URL"
        echo "Description: $DESCRIPTION"
    } > "$C/control"
    chmod 0644 "$C/control"
    if [ -n "$CONFFILES" ]; then
        for f in $CONFFILES; do echo "$f"; done | LC_ALL=C sort > "$C/conffiles"
        chmod 0644 "$C/conffiles"
    fi

    cat > "$C/postinst" <<'EOF'
#!/bin/sh
[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_postinst $0 $@
EOF
    cat > "$C/prerm" <<'EOF'
#!/bin/sh
[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0
. ${IPKG_INSTROOT}/lib/functions.sh
default_prerm $0 $@
EOF
    chmod 0755 "$C/postinst" "$C/prerm"
    if [ -s "$STAGE/postinst-pkg" ]; then cp "$STAGE/postinst-pkg" "$C/postinst-pkg"; chmod 0644 "$C/postinst-pkg"; fi
    if [ -s "$STAGE/prerm-pkg" ]; then cp "$STAGE/prerm-pkg" "$C/prerm-pkg"; chmod 0644 "$C/prerm-pkg"; fi
    (cd "$C" && tar $TARFLAGS -cf - . | gzip -n -9 > "$D/control.tar.gz")

    echo "2.0" > "$D/debian-binary"
    ipk="$OUT/${PKG_NAME}_${VERSION}_${ARCH}.ipk"
    rm -f "$ipk"
    (cd "$D" && tar $TARFLAGS -cf - ./debian-binary ./data.tar.gz ./control.tar.gz | gzip -n -9 > "$ipk")
    echo "built $ipk"
}

# ------------------------------------------------------------------------ .apk
build_apk() {
    echo "$VERSION" | grep -Eq '^[0-9]+(\.[0-9]+)*[a-z]?(_(alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*(-r[0-9]+)?$' \
        || die "version '$VERSION' is not valid for .apk (e.g. 1.1.0-r34 or 442-r1; no 'v' prefix, no '-beta', only one -rN) - check the VERSION file"
    command -v "$APK" >/dev/null 2>&1 || die "apk binary not found (set APK=/path/to/apk) - .apk skipped"
    if [ "$(id -u)" != "0" ]; then
        command -v fakeroot >/dev/null 2>&1 || die "run as root or install fakeroot (apk stores the file owner)"
        FR=fakeroot
    else
        FR=
    fi

    A=$STAGE/apk-root
    S=$STAGE/apk-scripts
    mkdir -p "$S"
    cp -a "$ROOT" "$A"
    mkdir -p "$A/lib/apk/packages"
    P=$A/lib/apk/packages

    # file list of the package, then the config files + checksums of their defaults
    (cd "$A" && find . -type f,l -printf '/%P\n' | LC_ALL=C sort) > "$STAGE/pkg.list"
    mv "$STAGE/pkg.list" "$P/$PKG_NAME.list"
    for f in $CONFFILES; do
        echo "$f" >> "$P/$PKG_NAME.conffiles"
        echo "$f $(sha256sum "$A$f" | cut -d' ' -f1)" >> "$P/$PKG_NAME.conffiles_static"
    done

    body() { [ ! -s "$1" ] || sed '/^\s*#!/d' "$1"; }
    {
        echo '#!/bin/sh'
        echo '[ "${IPKG_NO_SCRIPT}" = "1" ] && exit 0'
        echo '[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0'
        echo '. ${IPKG_INSTROOT}/lib/functions.sh'
        echo 'export root="${IPKG_INSTROOT}"'
        echo "export pkgname=\"$PKG_NAME\""
        echo 'add_group_and_user'
        echo 'default_postinst'
        body "$STAGE/postinst-pkg"
    } > "$S/post-install"
    {
        echo '#!/bin/sh'
        echo 'export PKG_UPGRADE=1'
        body "$S/post-install"
    } > "$S/post-upgrade"
    {
        echo '#!/bin/sh'
        echo '[ -s "${IPKG_INSTROOT}/lib/functions.sh" ] || exit 0'
        echo '. ${IPKG_INSTROOT}/lib/functions.sh'
        echo 'export root="${IPKG_INSTROOT}"'
        echo "export pkgname=\"$PKG_NAME\""
        echo 'default_prerm'
        body "$STAGE/prerm-pkg"
    } > "$S/pre-deinstall"
    chmod 0755 "$S/post-install" "$S/post-upgrade" "$S/pre-deinstall"

    apk_out="$OUT/${PKG_NAME}-${VERSION}_${ARCH}.apk"
    rm -f "$apk_out"
    set -- mkpkg \
        --info "name:$PKG_NAME" \
        --info "version:$VERSION" \
        --info "tags:openwrt:section=$SECTION" \
        --info "description:$DESCRIPTION" \
        --info "arch:$APK_ARCH" \
        --info "license:$LICENSE" \
        --info "origin:$PKG_NAME" \
        --info "maintainer:$MAINTAINER" \
        --script "post-install:$S/post-install" \
        --script "post-upgrade:$S/post-upgrade" \
        --script "pre-deinstall:$S/pre-deinstall" \
        --files "$A"
    [ -z "$DEPENDS" ] || set -- "$@" --info "depends:$DEPENDS"
    [ -z "$URL" ] || set -- "$@" --info "url:$URL"
    [ -z "$SIGN_KEY" ] || set -- "$@" --sign "$SIGN_KEY"
    $FR "$APK" "$@" --output "$apk_out"
    echo "built $apk_out"
}

case "$CMD" in
    ipk) build_ipk ;;
    apk) build_apk ;;
    all) build_ipk; build_apk ;;
esac
