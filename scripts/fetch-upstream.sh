#!/usr/bin/env bash
# Fetch libiec61850 at a pinned release, verify SHA-256, unpack and apply our patches.
# Source goes to $QNX_WORK/src (not into this repo).
# If the release tarball's checksum does not match (GitHub has re-generated
# archives before), fall back to a shallow git clone of the tag and accept it
# only if the tag points at the pinned commit.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO_DIR="$PWD"
WORK="${QNX_WORK:-$HOME/qnx-work}"

VERSION="v1.6.2.1"
URL="https://github.com/mz-automation/libiec61850/archive/refs/tags/${VERSION}.tar.gz"
SHA256="a0c970b00ccd8dd1145c2a7f5369a58ea0916cc2dbcbcbfe9ba0975e72afb514"
GIT_URL="https://github.com/mz-automation/libiec61850.git"
COMMIT="6e7a603c771d6124cd3cafea7ec38b7e0f2e7aaf"   # the commit tag v1.6.2.1 points at

TARBALL="$WORK/dl/libiec61850-${VERSION}.tar.gz"
SRC="$WORK/src/libiec61850-${VERSION#v}"

mkdir -p "$WORK/dl" "$WORK/src"
[ -f "$TARBALL" ] || curl -sSLf -o "$TARBALL" "$URL" || true
if [ -f "$TARBALL" ] && echo "$SHA256  $TARBALL" | sha256sum -c - ; then
    rm -rf "$SRC"
    tar -xzf "$TARBALL" -C "$WORK/src"
else
    echo "Tarball missing or checksum changed: cloning tag $VERSION and checking its commit"
    CLONE="$WORK/dl/libiec61850-git"
    rm -rf "$CLONE"
    git -c advice.detachedHead=false clone -q --depth 1 --branch "$VERSION" "$GIT_URL" "$CLONE"
    GOT=$(git -C "$CLONE" rev-parse HEAD)
    [ "$GOT" = "$COMMIT" ] || { echo "ERROR: tag $VERSION is commit $GOT, expected $COMMIT"; exit 1; }
    echo "Tag $VERSION is the pinned commit $COMMIT"
    rm -rf "$SRC"
    mkdir -p "$SRC"
    git -C "$CLONE" archive HEAD | tar -x -C "$SRC"
fi
for p in "$REPO_DIR"/patches/*.patch; do
    [ -e "$p" ] || continue
    echo "Applying $(basename "$p")"
    patch -d "$SRC" -p1 --forward < "$p"
done
echo "Source ready: $SRC"
