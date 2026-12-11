#!/usr/bin/env bash
# Fetch libiec61850 at a pinned release, verify SHA-256, unpack and apply our patches.
# Source goes to $QNX_WORK/src (not into this repo).
set -euo pipefail
cd "$(dirname "$0")/.."
REPO_DIR="$PWD"
WORK="${QNX_WORK:-$HOME/qnx-work}"

VERSION="v1.6.2.1"
URL="https://github.com/mz-automation/libiec61850/archive/refs/tags/${VERSION}.tar.gz"
SHA256="a0c970b00ccd8dd1145c2a7f5369a58ea0916cc2dbcbcbfe9ba0975e72afb514"

TARBALL="$WORK/dl/libiec61850-${VERSION}.tar.gz"
SRC="$WORK/src/libiec61850-${VERSION#v}"

mkdir -p "$WORK/dl" "$WORK/src"
[ -f "$TARBALL" ] || curl -sSLf -o "$TARBALL" "$URL"
echo "$SHA256  $TARBALL" | sha256sum -c -

rm -rf "$SRC"
tar -xzf "$TARBALL" -C "$WORK/src"
for p in "$REPO_DIR"/patches/*.patch; do
    [ -e "$p" ] || continue
    echo "Applying $(basename "$p")"
    patch -d "$SRC" -p1 --forward < "$p"
done
echo "Source ready: $SRC"
