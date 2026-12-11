#!/usr/bin/env bash
# Stop the QEMU instance started by start-qemu.sh (only that pid).
set -euo pipefail
source "$(dirname "$0")/env.sh"
PIDF="$VM_DIR/output/qemu.pid"
PID=$(cat "$PIDF" 2>/dev/null || true)
if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    ssh "${SSH_OPTS[@]}" root@127.0.0.1 shutdown 2>/dev/null || true
    for _ in $(seq 1 10); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
    kill "$PID" 2>/dev/null || true
    for _ in $(seq 1 10); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
    echo "QEMU stopped"
else
    echo "QEMU not running"
fi
rm -f "$PIDF"
