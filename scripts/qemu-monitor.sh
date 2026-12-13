#!/usr/bin/env bash
# Send one QEMU monitor (HMP) command to a running guest and print the answer.
# Usage: GUEST=a|b [IMAGE=dev|prod] scripts/qemu-monitor.sh '<command>'
# Examples (net1 is the GOOSE NIC vtnet1, see start-qemu.sh):
#   scripts/qemu-monitor.sh 'set_link net1 off'     drop every frame to and from vtnet1
#   scripts/qemu-monitor.sh 'set_link net1 on'
#   scripts/qemu-monitor.sh 'object_add filter-buffer,id=delay1,netdev=net1,queue=rx,interval=3000000'
#                                                   hold received frames and release them every 3 s
#   scripts/qemu-monitor.sh 'object_del delay1'
# These act only on the project's own QEMU guests.
set -euo pipefail
source "$(dirname "$0")/env.sh" >/dev/null
SOCK="$STATE_DIR/monitor.sock"
[ -S "$SOCK" ] || { echo "no monitor socket $SOCK (guest $GUEST not running?)"; exit 1; }
python3 -I - "$SOCK" "$1" <<'EOF'
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.settimeout(2)

def read_until_prompt():
    buf = b''
    try:
        while not buf.rstrip().endswith(b'(qemu)'):
            chunk = s.recv(4096)
            if not chunk:
                break
            buf += chunk
    except socket.timeout:
        pass
    return buf

read_until_prompt()                       # banner
s.sendall(sys.argv[2].encode() + b'\n')
out = read_until_prompt().decode(errors='replace')
# HMP echoes the command with terminal escapes; print only the answer lines.
lines = [l for l in out.replace('\r', '').split('\n') if l and '(qemu)' not in l and sys.argv[2] not in l]
print('\n'.join(lines))
EOF
