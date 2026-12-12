# Helpers for scripts that drive both QNX guests. Source, don't run.
#   guest_env a|b          set SSH_PORT, MMS_PORT, STATE_DIR, SSH_OPTS for that guest
#   gssh a|b <cmd>         run a command on the guest as root
#   gscp a|b <args>        scp to/from the guest (use root@127.0.0.1:path)
#   stage_apps <names...>  strip QNX builds of our apps into $WORK/stage/apps
#   guests_up              (re)boot both guests with the GOOSE NIC vtnet1;
#                          set PCAP_A / PCAP_B first to record vtnet1 of each guest
#   guests_down            stop both guests
#   install_apps a|b <files...>  copy files to /data/demo, set owners for the demo uids
#   start_guard a|b        start goose_guard (/dev/goose on vtnet1) from /data/demo
#   start_slm a|b          start slm with /data/demo/slm-a|b.xml: server-monitor, goose_guard, then
#                          the relay (a) or the breaker (b), all restarted by slm when they die
#   slm_test_config a|b <out>  slm-a|b.xml with the guard's test hang hook on (-H)
#   gpid a|b <name>        pid of /data/demo/<name> on the guest (empty if not running)
# Optional GOOSE authentication (docs/GOOSE_AUTH.md): with GOOSE_AUTH=1 every
# guard is started with -k /data/demo/goose.key, the receive allowlist for
# the relay's APPID and the replay state file /data/demo/guard/replay.state
# ($AUTH_ARGS: RUN_GUARD, and slm-a|b.xml as install_apps copies them), and
# install_apps installs the key (owner 1101, mode 400), makes the state
# directory /data/demo/guard (owner 1101, mode 700) and removes any old state
# file. The key is made once in $GOOSE_KEY_FILE (outside the repository).
# Unset or 0: every command is as without authentication.
# The image enforces policy/secpol.txt, so each program starts with its own
# security type and a non-root uid (see RUN_* below and the policy header).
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
    scripts/make-guest-b.sh --force >/dev/null   # B = fresh copy of A, so both run the same image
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

GOOSE_KEY_FILE="${GOOSE_KEY_FILE:-${WORK:-$HOME/qnx-work}/goose-auth/goose.key}"
AUTH_ARGS=""
if [ "${GOOSE_AUTH:-0}" = 1 ]; then
    AUTH_ARGS="-k /data/demo/goose.key -A 0x3001:01:0c:cd:01:00:30 -s /data/demo/guard/replay.state"
    if [ ! -f "$GOOSE_KEY_FILE" ]; then
        mkdir -p "$(dirname "$GOOSE_KEY_FILE")"
        ( umask 077; head -c 32 /dev/urandom > "$GOOSE_KEY_FILE" )
    fi
fi
RUN_GUARD="on -T goose_guard_t -u 1101:1100 /data/demo/goose_guard -i vtnet1${AUTH_ARGS:+ $AUTH_ARGS}"
# Guest A's guard lets only the relay's uid write the trip APPID to its multicast address.
GUARD_A_RULES="-W 1102:0x3001:01:0c:cd:01:00:30"
# MMS password: relay and breaker read it from /data/demo/mms.pw (installed by
# install_apps from $MMS_PW_FILE); mmsctl on the host sends $MMS_PASSWORD (env.sh).
# The tests inject faults through the relay's test input, which is accepted
# only in test mode, so RUN_RELAY starts the relay in test mode (-T).
# RUN_RELAY_NORMAL starts it in normal mode (access-test.sh, slm-a.xml).
RUN_RELAY_NORMAL="on -T relay_t -u 1102:1100 /data/demo/relay -i /dev/goose -a /data/demo/mms.pw"
RUN_RELAY="$RUN_RELAY_NORMAL -T"
RUN_BREAKER="on -T breaker_t -u 1103:1100 /data/demo/breaker -i /dev/goose -a /data/demo/mms.pw"
RUN_SLM="on -T slm_t /data/demo/slm -R 20/min"   # + /data/demo/slm-a.xml or slm-b.xml
# server-monitor from the SDP; slm-a.xml and slm-b.xml start it from /data/demo.
SERVMON="$QNX_TARGET/x86_64/sbin/server-monitor"
# slm_test_config a|b <out>: slm-a|b.xml with the guard's test hook on (-H:
# accepts DCMD_GOOSE_TEST_HANG, apps/goose-guard/goose_hang.c). Development
# image tests only; the production images use slm-a|b.xml unchanged.
slm_test_config() {
    sed 's#<SLM:args>-i vtnet1#<SLM:args>-H -i vtnet1#' "scripts/guest/slm-$1.xml" > "$2"
    grep -q -- '<SLM:args>-H -i vtnet1' "$2"
}

# slm_auth_config <in> <out>: the slm configuration with the guard's
# authentication options added (GOOSE_AUTH=1).
slm_auth_config() {
    sed "s#<SLM:args>\(-H \)\{0,1\}-i vtnet1#&${AUTH_ARGS:+ $AUTH_ARGS}#" "$1" > "$2"
    grep -q -- "-i vtnet1 -k /data/demo/goose.key" "$2"
}

install_apps() {
    local g=$1; shift
    local files=() f
    for f in "$@"; do
        if [ "${GOOSE_AUTH:-0}" = 1 ] && [[ "$(basename "$f")" =~ ^slm-[ab]\.xml$ ]]; then
            mkdir -p "$WORK/stage/auth"
            slm_auth_config "$f" "$WORK/stage/auth/$(basename "$f")" || { echo "slm_auth_config failed for $f" >&2; return 1; }
            f="$WORK/stage/auth/$(basename "$f")"
        fi
        files+=("$f")
    done
    gscp "$g" "${files[@]}" root@127.0.0.1:/data/demo/
    # Programs readable and executable by all; relay log directory owned by the relay's uid.
    gssh "$g" 'chmod 755 /data/demo /data/demo/*; mkdir -p /data/demo/log;
               chown 0:1100 /data/demo/log; chmod 770 /data/demo/log'
    # MMS password file: readable by group 1100 (relay and breaker) only.
    gscp "$g" "$MMS_PW_FILE" root@127.0.0.1:/data/demo/mms.pw
    gssh "$g" 'chown 0:1100 /data/demo/mms.pw; chmod 440 /data/demo/mms.pw'
    # GOOSE authentication key: owner the guard's uid 1101, group 0, mode 400.
    # Not group 1100: the relay and breaker are in that group.
    if [ "${GOOSE_AUTH:-0}" = 1 ]; then
        gscp "$g" "$GOOSE_KEY_FILE" root@127.0.0.1:/data/demo/goose.key
        gssh "$g" 'chown 1101:0 /data/demo/goose.key; chmod 400 /data/demo/goose.key
                   mkdir -p /data/demo/guard; chown 1101:0 /data/demo/guard; chmod 700 /data/demo/guard
                   rm -f /data/demo/guard/replay.state /data/demo/guard/replay.state.tmp'
    else
        gssh "$g" 'rm -f /data/demo/goose.key; rm -rf /data/demo/guard' >/dev/null
    fi
}

start_guard() {
    local rules=""
    [ "$1" = a ] && rules="$GUARD_A_RULES"
    gssh "$1" "$RUN_GUARD $rules < /dev/null > /data/demo/guard.log 2>&1 &
               waitfor /dev/goose 5 && cat /data/demo/guard.log"
}

start_slm() {
    local g=$1 app=relay
    [ "$g" = b ] && app=breaker
    gssh "$g" "rm -f /data/demo/log/*; $RUN_SLM /data/demo/slm-$g.xml < /dev/null > /data/demo/slm.out 2>&1 &
               waitfor /dev/goose 10 && sleep 1 && pidin -f an | grep -E 'slm|server-monitor|goose_guard|$app' | grep -v grep"
}

gpid() { gssh "$1" 'pidin -f an' | awk -v p="/data/demo/$2" '$2 == p || $2 == substr(p, 2) {print $1; exit}'; }
