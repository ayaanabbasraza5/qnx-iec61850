#!/usr/bin/env bash
# Build a QNX 8.0 x86_64 QEMU image with mkqnximage.
#
#   scripts/build-image.sh [dev]      development image ($WORK/vm), used by the test scripts:
#                                     sshd with key-only root login (the key in $WORK/ssh),
#                                     root has a random password nobody knows, no other users
#   scripts/build-image.sh prod-a     production image for guest A ($WORK/vm-prod-a)
#   scripts/build-image.sh prod-b     production image for guest B ($WORK/vm-prod-b)
#                                     no sshd, no qconn, no console shell; at boot slm starts
#                                     server-monitor and goose_guard, waits for /dev/goose, then
#                                     starts the relay (A) or the breaker (B), and restarts them
#                                     if they die; server-monitor kills a hung guard
# Extra arguments go to mkqnximage. Both kinds enforce policy/secpol.txt.
# GOOSE authentication (docs/GOOSE_AUTH.md) is ON by default in the
# production images; GOOSE_AUTH=0 turns it off. With it on, the guard gets
# -k /data/demo/goose.key, the receive allowlist and -s (replay state file)
# in slm.xml; the key from $GOOSE_KEY_FILE (default $WORK/goose-auth/goose.key,
# 32 random bytes made here if missing, never in the repository) goes into
# the image with owner uid 1101, group 0, mode 400; and the directory
# demo/guard (owner uid 1101, mode 700) holds the state file. The boot script
# then also prints the guard's authentication line. With GOOSE_AUTH=0 the build files are the same
# as without this feature. The development image never has the key; its tests
# turn authentication on themselves (GOOSE_AUTH=1, scripts/lib-guests.sh).
#
# How the production image is made (mkqnximage's documented hooks, files in
# $VM_DIR/local/snippets):
#   data_files.custom  the demo programs, slm, server-monitor and the slm configuration under /data/demo
#   post_start.custom  brings up vtnet1 and starts slm (scripts/image/post_start.custom)
#   ifs_files.custom   libexpat.so.2 in /proc/boot (slm needs it at boot)
#   generate.custom    regenerates startup.sh from a copy of the SDP's
#                      inputs/startup.sh with the sshd/qconn/gdbserver block
#                      removed (awk at build time; no SDP file is kept in git)
# The dev image uses generate.custom too: system.build from a copy of the SDP
# template with "KbdInteractiveAuthentication no" added to sshd_config.
# --build makes mkqnximage rebuild the image, so a changed policy file is always used.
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

# Root gets a random password that is not stored anywhere: root logs
# in over ssh with the key only (dev) or not at all (prod).
ROOTPW="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
COMMON=(--noprompt --type=qemu --arch=x86_64 --hostname="$HOST" --ip=dhcp --ram="$VM_RAM"
        --cpu="$VM_CPUS" --graphics=no --users="root/$ROOTPW" --secpol=secure --policy="$POLICY")
mkdir -p "$DIR/local/snippets"

if [ "$KIND" = dev ]; then
    mkdir -p "$(dirname "$SSH_KEY")"
    [ -f "$SSH_KEY" ] || ssh-keygen -q -t ed25519 -N '' -C qnx-guest -f "$SSH_KEY"
    chmod 600 "$SSH_KEY"
    rm -f "$DIR/local/snippets/ifs_files.custom"
    # Key-only ssh: the SDP's sshd_config sets PasswordAuthentication no but
    # leaves keyboard-interactive (PAM) on. Regenerate system.build from a copy
    # of the SDP template with KbdInteractiveAuthentication no added.
    sed 's/^PasswordAuthentication no$/PasswordAuthentication no\nKbdInteractiveAuthentication no/' \
        "$TOOL_DIR/inputs/system.build" > "$DIR/local/system-dev.build"
    grep -q '^KbdInteractiveAuthentication no$' "$DIR/local/system-dev.build" || { echo "sshd_config edit failed"; exit 1; }
    cat > "$DIR/local/snippets/generate.custom" <<EOF
# Key-only ssh for the development image (scripts/build-image.sh).
generate_file $DIR/local/system-dev.build output/build/system.build
EOF
    cd "$DIR"
    mkqnximage "${COMMON[@]}" --ssh-ident="$SSH_KEY.pub" --build "$@"
    grep -q '^KbdInteractiveAuthentication no$' output/build/system.build || { echo "ERROR: keyboard-interactive login still on"; exit 1; }
else
    APPS="$WORK/build/apps-qnx"
    [ -x "$APPS/$APP" ] && [ -x "$APPS/goose_guard" ] && [ -x "$APPS/net_probe" ] || {
        echo "Build the apps first: scripts/build-apps.sh qnx"; exit 1; }
    ST="$DIR/local/files"; mkdir -p "$ST"
    for b in goose_guard "$APP" net_probe; do ntox86_64-strip -o "$ST/$b" "$APPS/$b"; done
    cp "$QNX_TARGET/x86_64/usr/sbin/slm" "$ST/slm"
    cp "$QNX_TARGET/x86_64/sbin/server-monitor" "$ST/server-monitor"
    cp "scripts/guest/slm-$ROLE.xml" "$ST/slm.xml"
    # The production guard never gets the test hook (-H, DCMD_GOOSE_TEST_HANG).
    grep -q '<SLM:args>-H' "$ST/slm.xml" && { echo "ERROR: test hook -H in slm.xml"; exit 1; }
    KEYLINE=""
    if [ "${GOOSE_AUTH:-1}" = 1 ]; then   # production default: on
        GOOSE_KEY_FILE="${GOOSE_KEY_FILE:-$WORK/goose-auth/goose.key}"
        if [ ! -f "$GOOSE_KEY_FILE" ]; then
            mkdir -p "$(dirname "$GOOSE_KEY_FILE")"
            ( umask 077; head -c 32 /dev/urandom > "$GOOSE_KEY_FILE" )
        fi
        [ "$(stat -c %s "$GOOSE_KEY_FILE")" = 32 ] || { echo "ERROR: $GOOSE_KEY_FILE is not 32 bytes"; exit 1; }
        sed -i 's#<SLM:args>-i vtnet1#<SLM:args>-i vtnet1 -k /data/demo/goose.key -A 0x3001:01:0c:cd:01:00:30 -s /data/demo/guard/replay.state#' "$ST/slm.xml"
        grep -q -- '<SLM:args>-i vtnet1 -k /data/demo/goose.key' "$ST/slm.xml" || { echo "ERROR: -k not in slm.xml"; exit 1; }
        # Key, and the directory for the guard's replay state file (-s).
        KEYLINE="[uid=1101 gid=0 perms=400] demo/goose.key=$GOOSE_KEY_FILE
[uid=1101 gid=0 dperms=700 type=dir] demo/guard"
    fi
    # startup.sh without the remote-access services (sshd, qconn, gdbserver)
    # and without the root shells on the serial consoles.
    awk '/^echo "---> Starting sshd"/ {skip=1; print "# sshd, qconn and gdbserver removed for the production image (scripts/build-image.sh)"}
         /^echo "---> Starting misc"/ {skip=0}
         /ksh -l/ {print "# console shell removed for the production image (scripts/build-image.sh)"; next}
         !skip' "$TOOL_DIR/inputs/startup.sh" > "$DIR/local/startup-prod.sh"
    grep -q 'bin/sshd' "$DIR/local/startup-prod.sh" && { echo "sshd still in startup-prod.sh"; exit 1; }
    cat > "$DIR/local/snippets/generate.custom" <<EOF
# Replace the generated startup.sh with one that starts no sshd (scripts/build-image.sh).
generate_file $DIR/local/startup-prod.sh output/build/startup.sh
EOF
    cat > "$DIR/local/snippets/data_files.custom" <<EOF
# Demo programs for the production image (scripts/build-image.sh).
[uid=0 gid=0 dperms=755 type=dir] demo
[uid=0 gid=1100 dperms=770 type=dir] demo/log
[uid=0 gid=0 perms=555] demo/goose_guard=$ST/goose_guard
[uid=0 gid=0 perms=555] demo/$APP=$ST/$APP
[uid=0 gid=0 perms=555] demo/net_probe=$ST/net_probe
[uid=0 gid=0 perms=555] demo/slm=$ST/slm
[uid=0 gid=0 perms=555] demo/server-monitor=$ST/server-monitor
[uid=0 gid=0 perms=444] demo/slm.xml=$ST/slm.xml
[uid=0 gid=1100 perms=440] demo/mms.pw=$MMS_PW_FILE
EOF
    [ -n "$KEYLINE" ] && echo "$KEYLINE" >> "$DIR/local/snippets/data_files.custom"
    cp scripts/image/post_start.custom "$DIR/local/snippets/post_start.custom"
    if [ -n "$KEYLINE" ]; then
        # Show the guard's authentication line (or its refusal) on the console.
        sed -i 's#^echo "---> qnx-iec61850: boot done"#echo "---> qnx-iec61850: goose_guard authentication"\ngrep -h -e "authentication on" -e "not starting" -e "replay state" /data/demo/log/goose_guard.log\n&#' \
            "$DIR/local/snippets/post_start.custom"
        grep -q 'goose_guard authentication' "$DIR/local/snippets/post_start.custom" || { echo "ERROR: post_start edit failed"; exit 1; }
    fi
    # slm needs libexpat. Started from the boot script with a security type,
    # the dynamic loader does not use LD_LIBRARY_PATH (the library in
    # /system/lib is not found), so the library also goes into the IFS.
    cat > "$DIR/local/snippets/ifs_files.custom" <<EOF
# libexpat for slm (scripts/build-image.sh)
libexpat.so.2=usr/lib/libexpat.so.2
EOF
    cd "$DIR"
    mkqnximage "${COMMON[@]}" --ssh-ident=none --build "$@"
    grep -q 'bin/sshd' output/build/startup.sh && { echo "ERROR: sshd in the built startup.sh"; exit 1; }
    grep -q 'ksh -l' output/build/startup.sh && { echo "ERROR: console shell in the built startup.sh"; exit 1; }
fi
ls -l "$DIR/output" | grep -E 'ifs.bin|disk-qemu$'
