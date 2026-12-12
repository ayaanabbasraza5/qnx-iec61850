#!/usr/bin/env bash
# End-to-end demo for the video: one short line per step.
#   guest A: server-monitor, goose_guard + relay (all started and restarted by slm;
#            slm-a.xml with the guard's test hook -H and the relay in test mode -T)
#   guest B: goose_guard + breaker
#   host:    mmsctl (MMS client), the "operator"
# Needs: scripts/build-image.sh (image with the security policy),
#        scripts/build-libiec61850.sh qnx|host, scripts/build-apps.sh qnx|host.
# Options (env): DEMO_PAUSE=<s>  pause between steps (default 2), for recording.
# The replay step sends one captured frame back into our own QEMU socket
# network (scripts/inject/goose_inject.py; 127.0.0.1 multicast, TTL 0).
# Detailed logs go to $WORK/demo/. The step lines are also saved to evidence/demo-run.txt.
# GOOSE_AUTH=1 (authentication, docs/GOOSE_AUTH.md; the video uses it): both guards run
# with -k, and two more steps show it: both guards log the same key id, and a
# forged trip with higher counters and no key is dropped by guard B.
# Exit 0 only if every step did what it says.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
source scripts/lib-guests.sh
PAUSE=${DEMO_PAUSE:-2}
LOGD="$WORK/demo"; mkdir -p "$LOGD"; rm -f "$LOGD"/*
TRANSCRIPT=evidence/demo-run.txt
M="$WORK/build/apps-host/mmsctl"
N=0; FAILS=0
PCAP_A=""; PCAP_B="$LOGD/goose-b.pcap"   # B's GOOSE NIC; the replay step resends a frame from it

relay() { "$M" 127.0.0.1 10102 "$@" 2>&1; }
brk()   { "$M" 127.0.0.1 10103 "$@" 2>&1; }
val()   { sed -n 's/.*\] = //p'; }       # value part of an mmsctl read
step()  {                                # step <ok:0|1> <text>
    N=$((N + 1))
    local mark="ok"; [ "$1" -eq 0 ] || { mark="FAILED"; FAILS=$((FAILS + 1)); }
    printf '%2d. %-94s %s\n' "$N" "$2" "$mark" | tee -a "$TRANSCRIPT"
    sleep "$PAUSE"
}
is() { [ "$1" = "$2" ] && echo 0 || echo 1; }

echo "# $(date -u +%F) scripts/demo.sh" > "$TRANSCRIPT"
grep -q "^OPT_SECPOL='secure'" "$VM_DIR/output/options" || { echo "Build the image first: scripts/build-image.sh"; exit 1; }
[ -x "$M" ] && [ -x "$WORK/build/apps-qnx/relay" ] || { echo "Build first: scripts/build-apps.sh qnx; scripts/build-apps.sh host"; exit 1; }

# 1. Boot
stage_apps relay breaker goose_guard net_probe goose_hang
guests_up > "$LOGD/boot.log" 2>&1
OK=$(gssh a 'ls /proc/boot/secpol.bin' >/dev/null 2>&1 && gssh b true && echo 0 || echo 1)
step "$OK" "Booted two QNX 8.0 guests in QEMU (A: relay, B: breaker), security policy enforced"

# 2. Start the programs
# Guest A: slm-a.xml with the guard's test hook (-H, for the hung-guard step)
# and the relay in test mode (-T: the fault goes in through its test input).
slm_test_config a "$LOGD/slm-a.xml" && sed -i 's#-a /data/demo/mms.pw</SLM:args>#-a /data/demo/mms.pw -T</SLM:args>#' "$LOGD/slm-a.xml"
install_apps a "$WORK/stage/apps/relay" "$WORK/stage/apps/goose_guard" "$WORK/stage/apps/net_probe" \
    "$WORK/stage/apps/goose_hang" "$QNX_TARGET/x86_64/usr/sbin/slm" "$SERVMON" "$LOGD/slm-a.xml" > "$LOGD/install.log" 2>&1
install_apps b "$WORK/stage/apps/breaker" "$WORK/stage/apps/goose_guard" >> "$LOGD/install.log" 2>&1
start_guard b > "$LOGD/guards.log" 2>&1
gssh b "exec $RUN_BREAKER" > "$LOGD/breaker.log" 2>&1 &
BRK=$!
start_slm a >> "$LOGD/guards.log" 2>&1
sleep 2
PS=$(gssh a 'pidin -F "%U %_ %N"'; gssh b 'pidin -F "%U %_ %N"')
OK=1; echo "$PS" | grep -q '1101 goose_guard_t' && echo "$PS" | grep -q '1102 relay_t' && echo "$PS" | grep -q '1103 breaker_t' \
    && echo "$PS" | grep -q '1104 server_monitor_t' && OK=0
step "$OK" "Started guards (uid 1101), relay (1102) and server-monitor (1104) under slm on A; breaker (1103) on B"
if [ "${GOOSE_AUTH:-0}" = 1 ]; then
    IDA=$(gssh a 'cat /data/demo/log/goose_guard.log' | sed -n 's/.*authentication on: .* key id \([0-9a-f]*\).*/\1/p' | tail -1)
    IDB=$(gssh b 'cat /data/demo/guard.log' | sed -n 's/.*authentication on: .* key id \([0-9a-f]*\).*/\1/p' | tail -1)
    step "$([ -n "$IDA" ] && [ "$IDA" = "$IDB" ] && echo 0 || echo 1)" "GOOSE authentication on in both guards (HMAC-SHA256, pre-shared key, key id ${IDA:-none} / ${IDB:-none})"
fi

# 3. Normal operation
OP=$(relay read QNXRelayA/PTOC1.Op.general ST | val); POS=$(brk read QNXBreakerB/XCBR1.Pos.stVal ST | val)
ST=$(brk read QNXBreakerB/LGOS1.St.stVal ST | val)
OK=$([ "$OP" = false ] && [ "$POS" = "on (closed)" ] && [ "$ST" = true ] && echo 0 || echo 1)
step "$OK" "Normal operation: relay not tripped, breaker closed, GOOSE heartbeat set to 1 s"

# 4. Fault
R=$(relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800)
step "$(is "${R##* }" ok)" "Fault injected over MMS: phase current 800 A, pickup threshold 500 A"
sleep 0.3

# 5. Trip
OP=$(relay read QNXRelayA/PTOC1.Op.general ST | val); STN=$(brk read QNXBreakerB/LGOS1.LastStNum.stVal ST | val)
OK=$([ "$OP" = true ] && [ "$STN" = 2 ] && echo 0 || echo 1)
step "$OK" "Relay tripped after its set 20 ms definite-time delay and sent the GOOSE trip (stNum 2)"

# 6. Breaker opens
POS=$(brk read QNXBreakerB/XCBR1.Pos.stVal ST | val)
step "$(is "$POS" "off (open)")" "Breaker opened on the GOOSE trip"

# 7. Fault cleared, close refused then accepted
R1=$(brk operate QNXBreakerB/XCBR1.Pos true)
relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 100 > /dev/null; sleep 0.3
R2=$(brk operate QNXBreakerB/XCBR1.Pos true)
OK=$([[ "$R1" == *refused* ]] && [[ "$R2" == *" ok (after select)"* ]] && echo 0 || echo 1)
step "$OK" "Close refused while tripped; fault cleared (100 A); operator closed the breaker over MMS (select, then operate)"

# Replay: resend the captured trip frame (stNum 2, older than the current 3).
python3 -I scripts/inject/goose_inject.py replay "$PCAP_B" 2 0 > "$LOGD/replay.log" 2>&1; sleep 0.5
POS=$(brk read QNXBreakerB/XCBR1.Pos.stVal ST | val)
D=$(gssh b 'grep -c "dropped GOOSE appId 0x3001 stNum 2 sqNum 0" /data/demo/guard.log' 2>/dev/null)
step "$([ "$POS" = "on (closed)" ] && [ "${D:-0}" -ge 1 ] && echo 0 || echo 1)" "Replayed old trip frame (stNum 2 < 3) dropped by the guard on B; breaker stays closed"
if [ "${GOOSE_AUTH:-0}" = 1 ]; then
    # Forged trip with higher counters and no key: without authentication this
    # opens the breaker (evidence/replay-after.txt, EXPECTED GAP).
    python3 -I scripts/inject/goose_inject.py forge 100000 0 true > "$LOGD/forge.log" 2>&1; sleep 0.5
    POS=$(brk read QNXBreakerB/XCBR1.Pos.stVal ST | val)
    D=$(gssh b 'grep -c "stNum 100000 sqNum 0 from .*: no authentication extension" /data/demo/guard.log' 2>/dev/null)
    sleep 2
    ST=$(brk read QNXBreakerB/LGOS1.St.stVal ST | val)
    step "$([ "$POS" = "on (closed)" ] && [ "${D:-0}" -ge 1 ] && [ "$ST" = true ] && echo 0 || echo 1)" "Forged trip, higher counters (stNum 100000), not signed: guard B dropped it; breaker closed, relay not locked out"
fi

# 8. Lost messages
gssh a 'slay -s STOP relay' > /dev/null; sleep 3
ST=$(brk read QNXBreakerB/LGOS1.St.stVal ST | val); AL=$(brk read QNXBreakerB/LGOS1.AlmCnt.stVal ST | val)
OK=$([ "$ST" = false ] && [ "$AL" = 1 ] && echo 0 || echo 1)
step "$OK" "Relay paused 3 s: breaker raised the lost-GOOSE alarm (nothing within TAL 2000 ms)"
gssh a 'slay -s CONT relay' > /dev/null; sleep 1
ST=$(brk read QNXBreakerB/LGOS1.St.stVal ST | val)
step "$(is "$ST" true)" "Relay resumed: the breaker cleared the alarm"

# 9. Kill and automatic restart
OLD=$(gssh a 'pidin -f an' | awk '/data\/demo\/relay/ {print $1; exit}')
gssh a "kill -9 $OLD"; sleep 2
NEW=$(gssh a 'pidin -f an' | awk '/data\/demo\/relay/ {print $1; exit}')
RST=$(grep -c 'publisher restarted' "$LOGD/breaker.log" || true)
OP=$(relay read QNXRelayA/PTOC1.Op.general ST | val); AL=$(brk read QNXBreakerB/LGOS1.AlmCnt.stVal ST | val)
OK=$([ -n "$NEW" ] && [ "$NEW" != "$OLD" ] && [ "$OP" = false ] && [ "$RST" -ge 1 ] && [ "$AL" = 1 ] && echo 0 || echo 1)
step "$OK" "Relay killed (SIGKILL); slm restarted it (pid $OLD -> ${NEW:-none}); back within TAL, no new alarm"

# 10. Intruder
P=$(gssh a 'on -T intruder_t /data/demo/net_probe')
OK=$([[ "$P" == *"/dev/bpf O_RDWR: refused"* ]] && [[ "$P" == *"/dev/goose O_WRONLY: refused"* ]] && echo 0 || echo 1)
step "$OK" "Intruder running as root (type intruder_t) refused: /dev/bpf and /dev/goose"
P=$(gssh a 'on -T relay_t -u 1102:1100 /data/demo/net_probe')
OK=$([[ "$P" == *"/dev/bpf O_RDWR: refused"* ]] && [[ "$P" == *"non-GOOSE frame to /dev/goose: refused"* ]] && echo 0 || echo 1)
step "$OK" "Even the relay's own uid cannot open /dev/bpf; the guard refuses a non-GOOSE frame"

# 11. Hung guard: the test request makes the guard on A stop answering;
# server-monitor kills it, slm starts a new one, the relay reconnects.
OLD=$(gpid a goose_guard)
H=$(gssh a '/data/demo/goose_hang' 2>&1); sleep 2
NEW=$(gpid a goose_guard)
OK=$([[ "$H" == *"is gone"* ]] && [ -n "$NEW" ] && [ "$NEW" != "$OLD" ] \
     && gssh a "slog2info -b server_monitor" | grep -q "Sent signal 9 to server $OLD" \
     && gssh a 'grep -q reopened /data/demo/log/relay.log' && echo 0 || echo 1)
step "$OK" "Guard on A hung (test request): server-monitor killed it, slm restarted it, the relay reconnected"

# 12. Trip still works
relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 900 > /dev/null; sleep 0.5
POS=$(brk read QNXBreakerB/XCBR1.Pos.stVal ST | val)
step "$(is "$POS" "off (open)")" "Trip still works through the guards: second fault (900 A) opened the breaker"
gssh a 'slog2info -b server_monitor' > "$LOGD/server-monitor-a.txt" 2>&1

gssh b 'slay -s INT breaker' > /dev/null 2>&1; wait "$BRK" 2>/dev/null
gssh a 'slog2info -b relay; slog2info -b goose_guard' > "$LOGD/slog2-a.txt" 2>&1
gssh a 'slay slm' > /dev/null 2>&1
guests_down
echo "Done: $((N - FAILS)) of $N steps ok. Logs: ${LOGD/#$HOME/\~}" | tee -a "$TRANSCRIPT"
[ "$FAILS" -eq 0 ]
