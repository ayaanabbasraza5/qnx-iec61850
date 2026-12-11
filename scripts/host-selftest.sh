#!/usr/bin/env bash
# The same 25-check self-test as on QNX (scripts/guest/selftest.sh), run on the
# Linux host against the host build of the patched library: upstream server
# examples with their upstream clients over loopback, on port 10300 (no root; 10102 and 10103 are the guests' MMS ports).
# Needs: scripts/build-libiec61850.sh host (builds the examples).
# Usage: scripts/host-selftest.sh [out-file]     default logs/host-selftest.txt
set -euo pipefail
cd "$(dirname "$0")/.."
WORK="${QNX_WORK:-$HOME/qnx-work}"
BUILD="$WORK/build/host"
SRC="$WORK/src/libiec61850-1.6.2.1"
STAGE="$WORK/stage/iec61850-host"
OUT="${1:-logs/host-selftest.txt}"
[ -d "$BUILD/examples" ] || { echo "Build the library first: scripts/build-libiec61850.sh host"; exit 1; }

rm -rf "$STAGE"; mkdir -p "$STAGE/bin" "$STAGE/cfg"
find "$BUILD/examples" -type f -perm -u+x ! -path '*CMakeFiles*' -exec cp {} "$STAGE/bin/" \;
find "$SRC/examples" -maxdepth 2 \( -name '*.cfg' -o -name '*.icd' -o -name '*.cid' \) -exec cp {} "$STAGE/cfg/" \;
cp -r "$SRC/examples/server_example_files/vmd-filestore" "$STAGE/cfg/"
mkdir -p "$(dirname "$OUT")"
PORT=10300 sh scripts/guest/selftest.sh "$STAGE/bin" > "$OUT" 2>&1 || true
scripts/notime.py fix "$OUT"
tail -1 "$OUT"
grep -q ' 0 failed' "$OUT"
