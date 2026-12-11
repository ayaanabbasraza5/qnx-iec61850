#!/usr/bin/env bash
# Create guest B's own disk: a copy of guest A's disk (same QNX image, same /data contents).
# Guest A must be stopped while copying. Re-run with --force to refresh the copy.
set -euo pipefail
source "$(dirname "$0")/env.sh" >/dev/null
SRC="$VM_DIR/output"; DST="$WORK/vm-b"
if [ -f "$DST/disk-qemu" ] && [ "${1:-}" != --force ]; then echo "Guest B disk exists: $DST"; exit 0; fi
if [ -f "$SRC/qemu.pid" ] && kill -0 "$(cat "$SRC/qemu.pid")" 2>/dev/null; then
    echo "Stop guest A first (scripts/stop-qemu.sh)"; exit 1
fi
mkdir -p "$DST"
cp "$SRC/disk-qemu" "$DST/"   # raw disk; the .vmdk descriptor is not used (see start-qemu.sh)
echo "Guest B disk: $DST"
