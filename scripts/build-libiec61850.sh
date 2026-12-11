#!/usr/bin/env bash
# Build libiec61850 (patched source from fetch-upstream.sh).
# Usage: scripts/build-libiec61850.sh qnx|host
#   qnx  -> cross-compile for QNX 8.0 x86_64 with qcc  ($QNX_WORK/build/qnx)
#   host -> native Linux build, host-side MMS client    ($QNX_WORK/build/host)
set -euo pipefail
cd "$(dirname "$0")/.."
TARGET="${1:?usage: $0 qnx|host}"
WORK="${QNX_WORK:-$HOME/qnx-work}"
SRC="$WORK/src/libiec61850-1.6.2.1"
BUILD="$WORK/build/$TARGET"
[ -d "$SRC" ] || scripts/fetch-upstream.sh

# MMS + GOOSE only: no TLS (mbedTLS not fetched), no R-GOOSE/R-SMV, no SNTP.
# Upstream unit tests are not in the release tarball.
OPTS=(-DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=OFF
      -DCONFIG_IEC61850_R_GOOSE=OFF -DCONFIG_IEC61850_R_SMV=OFF
      -DCONFIG_IEC61850_SNTP_CLIENT=OFF)

if [ "$TARGET" = qnx ]; then
    source "$PWD/scripts/env.sh"
    OPTS+=(-DCMAKE_TOOLCHAIN_FILE="$PWD/cmake/qnx800-x86_64.cmake")
fi

rm -rf "$BUILD"
cmake -S "$SRC" -B "$BUILD" "${OPTS[@]}"
cmake --build "$BUILD" -j"$(nproc)"
echo "Build OK: $BUILD"
