#!/usr/bin/env bash
# Build a QNX 8.0 x86_64 QEMU image with mkqnximage.
#
#   scripts/build-image.sh [dev]      development image ($WORK/vm), used by the test scripts:
#                                     sshd with key-only root login (the key in $WORK/ssh),
#                                     root has a random password nobody knows, no other users
#   scripts/build-image.sh prod-a     production image for guest A ($WORK/vm-prod-a)
#   scripts/build-image.sh prod-b     production image for guest B ($WORK/vm-prod-b)
#                                     no sshd and no qconn; at boot slm starts goose_guard,
#                                     waits for /dev/goose, then starts the relay (A) or the
#                                     breaker (B), and restarts them if they die
# Extra arguments go to mkqnximage. Both kinds enforce policy/secpol.txt.
#
# How the production image is made (mkqnximage's documented hooks, files in
# $VM_DIR/local/snippets):
#   data_files.custom  our programs, slm and the slm configuration under /data/demo
#   post_start.custom  brings up vtnet1 and starts slm (scripts/image/post_start.custom)
#   generate.custom    regenerates startup.sh from a copy of the SDP's
#                      inputs/startup.sh with the sshd/qconn/gdbserver block
#                      removed (sed at build time; no SDP file is kept in git)
# --build forces a rebuild: mkqnximage does not notice a changed policy file.
set -euo pipefail
cd "$(dirname "$0")/.."
KIND="${1:-dev}"; [ $# -gt 0 ] && shift
REPO="$PWD"
POLICY="$REPO/policy/secpol.txt"
source scripts/env.sh >/dev/null
TOOL_DIR="$QNX_SDP/host/common/mkqnximage"   # the content mkqnximage uses

case "$KIND" in
    dev)    DIR="$VM_DIR";        HOST=qnx-iec61850 ;;
    prod-a) DIR="$WORK/vm-prod-a"; HOST=qnx-prod-a; ROLE=a; APP=relay ;;
    prod-b) DIR="$WORK/vm-prod-b"; HOST=qnx-prod-b; ROLE=b; APP=breaker ;;
    *) echo "usage: $0 [dev|prod-a|prod-b] [mkqnximage options]"; exit 1 ;;
esac

# Root gets a random password that is not stored anywhere we read: root logs
# in over ssh with the key only (dev) or not at all (prod).
ROOTPW="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
COMMON=(--noprompt --type=qemu --arch=x86_64 --hostname="$HOST" --ip=dhcp --ram="$VM_RAM"
        --cpu="$VM_CPUS" --graphics=no --users="root/$ROOTPW" --secpol=secure --policy="$POLICY")
mkdir -p "$DIR/local/snippets"

if [ "$KIND" = dev ]; then
    mkdir -p "$(dirname "$SSH_KEY")"
    [ -f "$SSH_KEY" ] || ssh-keygen -q -t ed25519 -N '' -C qnx-guest -f "$SSH_KEY"
    chmod 600 "$SSH_KEY"
    # A dev image built before by this script must not keep production snippets.
    rm -f "$DIR/local/snippets/generate.custom"
    cd "$DIR"
    mkqnximage "${COMMON[@]}" --ssh-ident="$SSH_KEY.pub" --build "$@"
else
    APPS="$WORK/build/apps-qnx"
    [ -x "$APPS/$APP" ] && [ -x "$APPS/goose_guard" ] && [ -x "$APPS/net_probe" ] || {
        echo "Build the apps first: scripts/build-apps.sh qnx"; exit 1; }
    ST="$DIR/local/files"; mkdir -p "$ST"
    for b in goose_guard "$APP" net_probe; do ntox86_64-strip -o "$ST/$b" "$APPS/$b"; done
    cp "$QNX_TARGET/x86_64/usr/sbin/slm" "$ST/slm"
    cp "scripts/guest/slm-$ROLE.xml" "$ST/slm.xml"
    # startup.sh without the remote-access services.
    awk '/^echo "---> Starting sshd"/ {skip=1; print "# sshd, qconn and gdbserver removed for the production image (scripts/build-image.sh)"}
         /^echo "---> Starting misc"/ {skip=0}
         !skip' "$TOOL_DIR/inputs/startup.sh" > "$DIR/local/startup-prod.sh"
    grep -q 'bin/sshd' "$DIR/local/startup-prod.sh" && { echo "sshd still in startup-prod.sh"; exit 1; }
    cat > "$DIR/local/snippets/generate.custom" <<EOF
# Replace the generated startup.sh with one that starts no sshd (scripts/build-image.sh).
generate_file $DIR/local/startup-prod.sh output/build/startup.sh
EOF
    cat > "$DIR/local/snippets/data_files.custom" <<EOF
# Demo programs for the production image (scripts/build-image.sh).
[uid=0 gid=0 perms=755 type=dir] demo
[uid=0 gid=1100 perms=770 type=dir] demo/log
[uid=0 gid=0 perms=555] demo/goose_guard=$ST/goose_guard
[uid=0 gid=0 perms=555] demo/$APP=$ST/$APP
[uid=0 gid=0 perms=555] demo/net_probe=$ST/net_probe
[uid=0 gid=0 perms=555] demo/slm=$ST/slm
[uid=0 gid=0 perms=444] demo/slm.xml=$ST/slm.xml
EOF
    cp scripts/image/post_start.custom "$DIR/local/snippets/post_start.custom"
    cd "$DIR"
    mkqnximage "${COMMON[@]}" --ssh-ident=none --build "$@"
    grep -q 'bin/sshd' output/build/startup.sh && { echo "ERROR: sshd in the built startup.sh"; exit 1; }
fi
ls -l "$DIR/output" | grep -E 'ifs.bin|disk-qemu$'
