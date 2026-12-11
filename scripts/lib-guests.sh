# Helpers for scripts that drive both QNX guests. Source, don't run.
#   guest_env a|b          set SSH_PORT, MMS_PORT, STATE_DIR, SSH_OPTS for that guest
#   gssh a|b <cmd>         run a command on the guest as root
#   gscp a|b <args>        scp to/from the guest (use root@127.0.0.1:path)
#   stage_apps <names...>  strip QNX builds of our apps into $WORK/stage/apps
#   guests_up              (re)boot both guests with the GOOSE NIC vtnet1;
#                          set PCAP_A / PCAP_B first to record vtnet1 of each guest
#   guests_down            stop both guests
#   start_guard a|b        start goose_guard (/dev/goose on vtnet1) from /data/demo
# Guest A: ssh 127.0.0.1:2222, MMS 127.0.0.1:10102. Guest B: 2223 and 10103.
GOOSE_NETSPEC="mcast=230.0.0.1:12345,localaddr=127.0.0.1"

# env.sh keeps values that are already set, so clear the per-guest ones first;
# a stale SSH_PORT would reach the wrong guest.
guest_env() { unset SSH_PORT MMS_PORT STATE_DIR; GUEST=$1; source scripts/env.sh >/dev/null; }
gssh() { local g=$1; shift; ( guest_env "$g"; ssh "${SSH_OPTS[@]}" root@127.0.0.1 "$@" ); }
gscp() { local g=$1; shift; ( guest_env "$g"; scp "${SCP_OPTS[@]}" "$@" ); }

stage_apps() {
    mkdir -p "$WORK/stage/apps"
    local b
    for b in "$@"; do
        ntox86_64-strip -o "$WORK/stage/apps/$b" "$WORK/build/apps-qnx/$b"
    done
}

guests_down() {
    ( unset SSH_PORT MMS_PORT STATE_DIR; GUEST=b scripts/stop-qemu.sh >/dev/null 2>&1 || true )
    ( unset SSH_PORT MMS_PORT STATE_DIR; GUEST=a scripts/stop-qemu.sh >/dev/null 2>&1 || true )
}

guests_up() {
    guests_down
    scripts/make-guest-b.sh >/dev/null
    rm -f "${PCAP_A:-/nonexistent}" "${PCAP_B:-/nonexistent}"
    ( unset SSH_PORT MMS_PORT STATE_DIR
      GUEST=a GOOSE_NET="$GOOSE_NETSPEC" GOOSE_MAC=52:54:00:61:85:0a GOOSE_PCAP="${PCAP_A:-}" scripts/start-qemu.sh )
    ( unset SSH_PORT MMS_PORT STATE_DIR
      GUEST=b GOOSE_NET="$GOOSE_NETSPEC" GOOSE_MAC=52:54:00:61:85:0b GOOSE_PCAP="${PCAP_B:-}" scripts/start-qemu.sh )
    local g
    for g in a b; do
        gssh $g "hostname qnx-$g; mkdir -p /data/demo; ifconfig vtnet1 up"
    done
}

start_guard() {
    gssh "$1" '/data/demo/goose_guard -i vtnet1 < /dev/null > /data/demo/guard.log 2>&1 &
               waitfor /dev/goose 5 && cat /data/demo/guard.log'
}
