#!/usr/bin/env bash
# Copy a binary into the running QNX guest and run it.
# Usage: scripts/copy-and-run.sh <local-binary> [args...]
set -euo pipefail
source "$(dirname "$0")/env.sh"
BIN="$1"; shift
DEST="/tmp/$(basename "$BIN")"
scp "${SCP_OPTS[@]}" "$BIN" "root@127.0.0.1:$DEST"
ssh "${SSH_OPTS[@]}" root@127.0.0.1 "chmod +x $DEST && $DEST $*"
