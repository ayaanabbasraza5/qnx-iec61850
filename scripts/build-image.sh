#!/usr/bin/env bash
# Build a minimal QNX 8.0 x86_64 QEMU image with mkqnximage.
set -euo pipefail
source "$(dirname "$0")/env.sh"

mkdir -p "$VM_DIR" "$(dirname "$SSH_KEY")"
[ -f "$SSH_KEY" ] || ssh-keygen -q -t ed25519 -N '' -C qnx-guest -f "$SSH_KEY"

cd "$VM_DIR"
mkqnximage --noprompt --type=qemu --arch=x86_64 --hostname=qnx-iec61850 \
    --ip=dhcp --ram="$VM_RAM" --cpu="$VM_CPUS" --graphics=no \
    --ssh-ident="$SSH_KEY.pub" "$@"
ls -l "$VM_DIR/output"
