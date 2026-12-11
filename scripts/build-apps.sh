#!/usr/bin/env bash
# Build our apps (apps/) against the libiec61850 build made by build-libiec61850.sh.
# Usage: scripts/build-apps.sh qnx|qnx-aarch64le|host     Output: $WORK/build/apps-$TARGET
set -euo pipefail
cd "$(dirname "$0")/.."
TARGET="${1:?usage: $0 qnx|qnx-aarch64le|host}"
WORK="${QNX_WORK:-$HOME/qnx-work}"
SRC="$WORK/src/libiec61850-1.6.2.1"
LIBBUILD="$WORK/build/$TARGET"
OUT="$WORK/build/apps-$TARGET"
[ -f "$LIBBUILD/src/libiec61850.a" ] || { echo "Build the library first: scripts/build-libiec61850.sh $TARGET"; exit 1; }
EXTRA=()
case "$TARGET" in
    qnx)           source scripts/env.sh >/dev/null; EXTRA=(-DCMAKE_TOOLCHAIN_FILE="$PWD/cmake/qnx800-x86_64.cmake") ;;
    qnx-aarch64le) source scripts/env.sh >/dev/null; EXTRA=(-DCMAKE_TOOLCHAIN_FILE="$PWD/cmake/qnx800-aarch64le.cmake") ;;
esac
cmake -S apps -B "$OUT" -DCMAKE_BUILD_TYPE=Release -DLIBIEC61850_SRC="$SRC" -DLIBIEC61850_BUILD="$LIBBUILD" "${EXTRA[@]}"
cmake --build "$OUT" -j"$(nproc)"
echo "Apps built: $OUT"
