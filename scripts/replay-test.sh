#!/usr/bin/env bash
# GOOSE replay and hostile-frame test, development image.
#
# SCOPE: the replayed, forged and malformed frames are sent by
# scripts/inject/goose_inject.py into the project's own QEMU socket network only
# (UDP multicast 230.0.0.1:12345 on 127.0.0.1, TTL 0). No root is needed.
#
# Usage: scripts/replay-test.sh before   programs from $WORK/stage/before-fix (before the fix):
#                                        shows that a replayed trip opens the breaker
#        scripts/replay-test.sh [after]  current build: guard firewall and breaker checks
# Writes evidence/replay-<mode>.txt and evidence/replay-<mode>-logs.txt.
# GOOSE_AUTH=1 (optional authentication, docs/GOOSE_AUTH.md; mode after only):
# the guards run with -k; the input-check frames and the flood are signed with the key
# (the breaker's own checks are still what those cases test); the EXPECTED GAP
# case becomes: a forged frame with higher counters and no key is dropped by
# guard B, and the real relay is not locked out.
# Pass/fail only, no measured times.
set -euo pipefail
cd "$(dirname "$0")/.."
MODE="${1:-after}"
source scripts/env.sh >/dev/null
source scripts/lib-guests.sh
EV=evidence
OUT="$EV/replay-$MODE.txt"
LOGS="$EV/replay-$MODE-logs.txt"
M="$WORK/build/apps-host/mmsctl"
INJ=scripts/inject/goose_inject.py
PCAP_A=""
PCAP_B="$WORK/replay-b.pcap"
FAILS=0

case "$MODE" in
    before) BIN="$WORK/stage/before-fix"; GUARD_A_OPTS=""
            # These programs predate the ACSE password (-a) and test mode (-T) options.
            RUN_RELAY="on -T relay_t -u 1102:1100 /data/demo/relay -i /dev/goose"
            RUN_BREAKER="on -T breaker_t -u 1103:1100 /data/demo/breaker -i /dev/goose" ;;
    after)  BIN="$WORK/stage/apps"; stage_apps relay breaker goose_guard net_probe
            GUARD_A_OPTS="$GUARD_A_RULES -W 0:0x3fff:01:0c:cd:01:00:3f -r 200" ;;
    *) echo "usage: $0 before|after"; exit 1 ;;
esac
[ -x "$M" ] || scripts/build-apps.sh host >/dev/null
stage_apps net_probe

relay() { "$M" 127.0.0.1 10102 "$@" 2>&1 || true; }
brk()   { "$M" 127.0.0.1 10103 "$@" 2>&1 || true; }
val()   { sed -n 's/.*\] = //p'; }
pos()   { brk read QNXBreakerB/XCBR1.Pos.stVal ST | val; }
st()    { brk read QNXBreakerB/LGOS1.St.stVal ST | val; }
c()     { if eval "$1"; then echo 0; else echo 1; fi; }
ok() {
    if [ "$2" -eq 0 ]; then printf 'PASS  %s\n' "$1" >> "$OUT"; else printf 'FAIL  %s\n' "$1" >> "$OUT"; FAILS=$((FAILS + 1)); fi
    [ -n "${3:-}" ] && printf '      %s\n' "$3" >> "$OUT"
    return 0
}
trip_cycle() {
    relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800 >/dev/null; sleep 0.5
    local p; p=$(pos)
    ok "$1: fault (800 A) -> breaker opened" "$(c '[ "$p" = "off (open)" ]')"
    relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 100 >/dev/null; sleep 0.5
    brk operate QNXBreakerB/XCBR1.Pos true >/dev/null; sleep 0.3
    p=$(pos)
    ok "$1: fault cleared, breaker closed over MMS" "$(c '[ "$p" = "on (closed)" ]')"
}
guard_start() {   # guard_start a|b [options]
    local g=$1; shift
    local auth=""
    [ "$MODE" = after ] && auth="$AUTH_ARGS"
    gssh "$g" "on -T goose_guard_t -u 1101:1100 /data/demo/goose_guard -i vtnet1 $auth $* < /dev/null >> /data/demo/guard.log 2>&1 &
               waitfor /dev/goose 5"
}
KEYOPT=()
[ "${GOOSE_AUTH:-0}" = 1 ] && KEYOPT=(--key "$GOOSE_KEY_FILE")
stats() { gssh "$1" "on -T breaker_t -u 1103:1100 /data/demo/net_probe -s"; }

guests_up
install_apps a "$BIN/relay" "$BIN/goose_guard" "$WORK/stage/apps/net_probe" >/dev/null
install_apps b "$BIN/breaker" "$BIN/goose_guard" "$WORK/stage/apps/net_probe" >/dev/null
guard_start a $GUARD_A_OPTS
guard_start b
gssh b "exec $RUN_BREAKER" > "$WORK/replay-breaker.txt" 2>&1 &
BRK=$!
sleep 1
gssh a "exec $RUN_RELAY" > "$WORK/replay-relay.txt" 2>&1 &
REL=$!
sleep 3

{
  echo "# $(date -u +%F) GOOSE replay and hostile frames, mode: $MODE"
  echo "# Frames are injected into our own QEMU socket network only (scripts/inject/goose_inject.py)."
  [ "$MODE" = before ] && echo "# Programs from before the fix: guard without firewall, breaker without the replay rule."
  [ "$MODE" = after ] && echo "# goose_guard A options: $GUARD_A_OPTS"
  [ "$MODE" = after ] && [ -n "$AUTH_ARGS" ] && echo "# GOOSE authentication on (GOOSE_AUTH=1), both guards: $AUTH_ARGS"
  echo
} > "$OUT"

ok "start: breaker closed, supervision healthy" "$(c '[ "$(pos)" = "on (closed)" ] && [ "$(st)" = true ]')"
trip_cycle "real trip"
LS=$(brk read QNXBreakerB/LGOS1.LastStNum.stVal ST | val)
ok "breaker has seen stNum 3 (trip at 2, clear at 3)" "$(c '[ "$LS" = 3 ]')" "LastStNum=$LS"

# The replay: the trip frame (stNum 2, sqNum 0, trip true) captured on B's NIC a moment ago.
R=$(python3 -I "$INJ" replay "$PCAP_B" 2 0 2>&1 || true)
sleep 0.5
P=$(pos)
if [ "$MODE" = before ]; then
    ok "replayed trip frame (stNum 2 < 3) OPENED the breaker: the vulnerability is real" \
       "$(c '[ "$P" = "off (open)" ]')" "$R; position after: $P"
    brk operate QNXBreakerB/XCBR1.Pos true >/dev/null
else
    ok "replayed trip frame (stNum 2 < 3) did not open the breaker" "$(c '[ "$P" = "on (closed)" ]')" "$R; position: $P"
    ok "goose_guard B dropped it with one log line" \
       "$(c 'gssh b "grep -c \"dropped GOOSE appId 0x3001 stNum 2 sqNum 0\" /data/demo/guard.log" | grep -qx 1')"

    # Second layer: guard B without its receive check (-R); the breaker must refuse the replay itself.
    gssh b 'slay goose_guard' >/dev/null || true
    sleep 0.5
    guard_start b -R
    sleep 2
    R=$(python3 -I "$INJ" replay "$PCAP_B" 2 0 2>&1 || true)
    sleep 0.5
    P=$(pos)
    ok "guard B restarted with -R: the breaker itself rejected the replay" \
       "$(c '[ "$P" = "on (closed)" ] && grep -q "replay or old frame rejected: stNum 2 sqNum 0" "$WORK/replay-breaker.txt"')" \
       "position: $P"
    ok "breaker reopened /dev/goose after the guard restart" "$(c 'grep -q "reopened /dev/goose" "$WORK/replay-breaker.txt"')"

    # Input checks, still with guard B's receive check off: each frame has
    # trip = true and a high stNum, and is wrong in one way. The breaker must
    # refuse it, log the reason and stay closed.
    s1() {   # s1 <inject command> <log text> <description>
        local before after p
        before=$(grep -c "GOOSE message refused: $2" "$WORK/replay-breaker.txt" || true)
        python3 -I "$INJ" "${KEYOPT[@]}" "$1" >> "$LOGS.inject" 2>&1
        sleep 0.2
        S1VALS="NdsCom=$(brk read QNXBreakerB/LGOS1.NdsCom.stVal ST | val) SimSt=$(brk read QNXBreakerB/LGOS1.SimSt.stVal ST | val) ConfRevNum=$(brk read QNXBreakerB/LGOS1.ConfRevNum.stVal ST | val)"
        p=$(pos)
        after=$(grep -c "GOOSE message refused: $2" "$WORK/replay-breaker.txt" || true)
        ok "input check: $3: refused and logged, breaker stayed closed" \
           "$(c '[ "$p" = "on (closed)" ] && [ "$after" -gt "$before" ]')" "LGOS1 just after: $S1VALS"
        sleep 1.5      # next real heartbeat clears NdsCom/SimSt
    }
    A0=$(brk read QNXBreakerB/LGOS1.AlmCnt.stVal ST | val)
    s1 confrev    "confRev 7, expected 1"                       "confRev 7 (configured 1)"
    s1 dataset    "data set reference QNXRelayA/LLN0\\\$dsOther" "data set reference QNXRelayA/LLN0\$dsOther"
    s1 simulation "simulation flag set"                          "simulation flag while not in test mode"
    s1 ndscom     "ndsCom is set"                                "ndsCom true"
    A1=$(brk read QNXBreakerB/LGOS1.AlmCnt.stVal ST | val)
    ok "input check: ndsCom true raised the GOOSE alarm at once (AlmCnt $A0 -> $A1)" \
       "$(c '[ "$A1" -gt "$A0" ] && grep -q "ndsCom is set.*ALARM raised" "$WORK/replay-breaker.txt"')"
    s1 members    "data set \(members do not match\|has 2 members\|member [0-9]\)" "two members of the wrong types"
    V="NdsCom=$(brk read QNXBreakerB/LGOS1.NdsCom.stVal ST | val) SimSt=$(brk read QNXBreakerB/LGOS1.SimSt.stVal ST | val) ConfRevNum=$(brk read QNXBreakerB/LGOS1.ConfRevNum.stVal ST | val) St=$(st)"
    ok "after the next real heartbeat: NdsCom false, SimSt false, ConfRevNum 1, supervision healthy" \
       "$(c '[ "$V" = "NdsCom=false SimSt=false ConfRevNum=1 St=true" ]')" "$V"
    gssh b 'slay goose_guard' >/dev/null || true
    # With authentication the replay state is kept in shared memory over a
    # guard restart (and in the state file over a reboot). The input-check frames above carried the real key (they stand for
    # a key holder) and moved it forward while -R was on; clear it, so the
    # restarted guard starts empty, as it does without authentication.
    [ -n "$AUTH_ARGS" ] && gssh b 'rm -f /dev/shmem/goose_guard.replay /data/demo/guard/replay.state'
    sleep 0.5
    guard_start b
    sleep 2

    # Hostile frames: none may crash anything.
    BPID=$(gpid b breaker); GPID=$(gpid b goose_guard)
    for k in truncated oversized badlen ethertype; do python3 -I "$INJ" "$k" >> "$LOGS.inject" 2>&1; done
    python3 -I "$INJ" "${KEYOPT[@]}" flood 2000 >> "$LOGS.inject" 2>&1
    sleep 2
    S=$(stats b)
    ok "truncated, oversized, bad-ASN.1-length, wrong-EtherType frames and a 2000-frame flood: breaker and guard B still run" \
       "$(c '[ "$(gpid b breaker)" = "$BPID" ] && [ "$(gpid b goose_guard)" = "$GPID" ] && [ "$(st)" = true ]')" "$S"
    ok "guard B counted the malformed frames" "$(c '[[ "$S" =~ rxMalformed=([1-9][0-9]*) ]]')"

    # Write side on A: allowlist and rate limit.
    W=$(gssh a "/data/demo/net_probe -A" 2>&1 || true)
    ok "root writing the relay's APPID 0x3001 refused by the allowlist" "$(c '[[ "$W" == *"refused other: Permission denied"* ]]')" "$W"
    W=$(gssh a "/data/demo/net_probe -F 1000" 2>&1 || true)
    ok "1000 fast writes by root (test APPID 0x3fff, allowed): the rate limit refused some" \
       "$(c '[[ "$W" =~ ([1-9][0-9]*)\ refused\ EAGAIN ]]')" "$W"
    S=$(gssh a "on -T breaker_t -u 1103:1100 /data/demo/net_probe -s" 2>&1 || true)
    printf '      guard A: %s\n' "$S" >> "$OUT"

    trip_cycle "real trip after the attacks"

    # The gap that remains without authentication: a forged frame with higher
    # counters and a current time. With authentication (GOOSE_AUTH=1) it has no
    # valid MAC and guard B drops it.
    R=$(python3 -I "$INJ" forge 100000 0 true 2>&1 || true)
    sleep 0.5
    P=$(pos)
    if [ -n "$AUTH_ARGS" ]; then
    ok "authentication on: a forged frame with higher counters (stNum 100000) and no key did not open the breaker" \
       "$(c '[ "$P" = "on (closed)" ]')" "$R; position: $P"
    ok "goose_guard B dropped it: no authentication extension (log line)" \
       "$(c 'gssh b "grep -c \"stNum 100000 sqNum 0 from .*: no authentication extension\" /data/demo/guard.log" | grep -qx 1')"
    sleep 3
    ok "the real relay is not locked out: supervision healthy" "$(c '[ "$(st)" = true ]')"
    trip_cycle "real trip after the forgery"
    else
    ok "EXPECTED GAP: a forged frame with higher counters (stNum 100000) opened the breaker (no authentication)" \
       "$(c '[ "$P" = "off (open)" ]')" "$R; position: $P"
    sleep 3
    ok "after the forgery the real relay's frames (lower stNum) are dropped: lost-GOOSE alarm" "$(c '[ "$(st)" = false ]')"
    gssh a 'slay relay' >/dev/null || true
    wait "$REL" 2>/dev/null || true
    gssh a "exec $RUN_RELAY" >> "$WORK/replay-relay.txt" 2>&1 &
    REL=$!
    sleep 3
    ok "relay restarted (stNum 1, sqNum 0, newer t): accepted again, alarm cleared" "$(c '[ "$(st)" = true ]')"
    fi
fi

gssh a 'slay -s INT relay' >/dev/null 2>&1 || true
gssh b 'slay -s INT breaker' >/dev/null 2>&1 || true
wait "$REL" "$BRK" 2>/dev/null || true
{
  echo "# goose_guard log, guest A"; gssh a 'cat /data/demo/guard.log'
  echo; echo "# goose_guard log, guest B"; gssh b 'cat /data/demo/guard.log'
  echo; echo "# breaker output (guest B)"; cat "$WORK/replay-breaker.txt"
  echo; echo "# relay output (guest A)"; cat "$WORK/replay-relay.txt"
  [ -f "$LOGS.inject" ] && { echo; echo "# injector output (host)"; cat "$LOGS.inject"; }
} > "$LOGS" 2>&1
rm -f "$LOGS.inject"
guests_down
scripts/notime.py fix "$OUT" "$LOGS"

grep -E '^(PASS|FAIL)' "$OUT"
echo "$(grep -c '^PASS' "$OUT") pass, $FAILS fail -> $OUT"
[ "$FAILS" -eq 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
