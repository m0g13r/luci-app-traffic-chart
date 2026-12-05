#!/bin/sh
# Build a BusyBox 1.36.1 (the version of OpenWrt 23.05) for the differential
# tests. Its ash must NOT prefer built-in applets over PATH lookups, and the
# tc applet is left out: the tests replace tc/ip/devlink/grep with PATH stubs.
# (Debian/Ubuntu busybox-static prefers applets, so the stubs are ignored.)
#
# Usage: scripts/build-test-busybox.sh [DEST_DIR]   (default: $HOME/bb136)
# Then:  PATH="DEST_DIR:$PATH" go test ./...
# 32-bit reference (for GOARCH=386 test runs; needs gcc-multilib):
#   BB_EXTRA_CFLAGS="-m32 -msse2 -mfpmath=sse" BB_EXTRA_LDFLAGS=-m32 scripts/build-test-busybox.sh DEST
#   GOARCH=386 CGO_ENABLED=0 PATH="DEST:$PATH" go test ./...
set -eu
dest=${1:-"$HOME/bb136"}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM
cd "$work"
curl -fsSL -o bb.zip https://codeload.github.com/mirror/busybox/zip/refs/tags/1_36_1
unzip -q bb.zip
cd busybox-1_36_1
make defconfig >/dev/null
for k in FEATURE_PREFER_APPLETS FEATURE_SH_STANDALONE FEATURE_SH_NOFORK FEATURE_SH_NOEXEC; do
    sed -i "s/^CONFIG_$k=y/# CONFIG_$k is not set/" .config
done
# OpenWrt 23.05 builds ash without the sleep and help builtins
# (BUSYBOX_DEFAULT_ASH_SLEEP / _ASH_HELP default n); defconfig enables them,
# which would make a PATH stub for sleep invisible to the shell.
for k in ASH_SLEEP ASH_HELP; do
    sed -i "s/^CONFIG_$k=y/# CONFIG_$k is not set/" .config
done
sed -i 's/^# CONFIG_STATIC is not set/CONFIG_STATIC=y/; s/^CONFIG_TC=y/# CONFIG_TC is not set/' .config
if [ -n "${BB_EXTRA_CFLAGS:-}" ]; then
    sed -i "s|^CONFIG_EXTRA_CFLAGS=.*|CONFIG_EXTRA_CFLAGS=\"$BB_EXTRA_CFLAGS\"|; s|^CONFIG_EXTRA_LDFLAGS=.*|CONFIG_EXTRA_LDFLAGS=\"${BB_EXTRA_LDFLAGS:-}\"|" .config
fi
make -j"$(nproc 2>/dev/null || echo 2)" >/dev/null
mkdir -p "$dest"
cp busybox "$dest/busybox"
echo "built $dest/busybox: $("$dest/busybox" 2>&1 | head -1)"
echo "run: PATH=\"$dest:\$PATH\" go test ./..."
