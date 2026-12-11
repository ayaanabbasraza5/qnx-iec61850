#!/usr/bin/env bash
# Supervision test on the development image (review item 1).
#   guest A: slm (slm-a.xml) supervises server-monitor, goose_guard and the relay
#   guest B: slm (slm-b.xml) supervises server-monitor, goose_guard and the breaker
#   The guards run with the test hook -H (slm_test_config in lib-guests.sh).
# Steps: kill each supervised program in turn (SIGKILL) and check that slm
# restarts it and that a trip still opens the breaker; drop and delay GOOSE
# frames from the host (QEMU monitor: set_link, filter-buffer on guest B's
# vtnet1) and check the lost-GOOSE alarm rises and clears; make each guard
# hang (goose_hang, test devctl) and check that server-monitor kills it, slm
# restarts it, the relay or breaker reopens /dev/goose and a trip still works;
# stop the relay with SIGSTOP (neither slm nor server-monitor sees a stopped
# relay); kill slm itself and show that nothing restarts the relay afterwards.
# Frame drop and delay act only on our own QEMU guests.
# Pass/fail only, no measured times. Writes evidence/supervise-test.txt and
# evidence/supervise-slog2.txt. Exit 0 only if every check passes.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
source scripts/lib-guests.sh
EV=evidence
OUT="$EV/supervise-test.txt"
M="$WORK/build/apps-host/mmsctl"
FAILS=0

[ -x "$M" ] || scripts/build-apps.sh host >/dev/null
stage_apps relay breaker goose_guard goose_hang
guests_up
SLM="$QNX_TARGET/x86_64/usr/sbin/slm"
slm_test_config a "$WORK/stage/slm-a.xml"; slm_test_config b "$WORK/stage/slm-b.xml"
install_apps a "$WORK/stage/apps/relay" "$WORK/stage/apps/goose_guard" "$WORK/stage/apps/goose_hang" \
    "$SLM" "$SERVMON" "$WORK/stage/slm-a.xml" >/dev/null
install_apps b "$WORK/stage/apps/breaker" "$WORK/stage/apps/goose_guard" "$WORK/stage/apps/goose_hang" \
    "$SLM" "$SERVMON" "$WORK/stage/slm-b.xml" >/dev/null

relay() { "$M" 127.0.0.1 10102 "$@" 2>&1 || true; }
brk()   { "$M" 127.0.0.1 10103 "$@" 2>&1 || true; }
val()   { sed -n 's/.*\] = //p'; }
mon()   { ( guest_env "$1"; scripts/qemu-monitor.sh "$2" ); }
ok()    { # ok <description> <condition result 0|1> [detail]
    if [ "$2" -eq 0 ]; then printf 'PASS  %s\n' "$1" >> "$OUT"; else printf 'FAIL  %s\n' "$1" >> "$OUT"; FAILS=$((FAILS + 1)); fi
    [ -n "${3:-}" ] && printf '      %s\n' "$3" >> "$OUT"
    return 0
}
c() { if eval "$1"; then echo 0; else echo 1; fi; }   # c '<shell condition>' -> 0 or 1
pos()   { brk read QNXBreakerB/XCBR1.Pos.stVal ST | val; }
st()    { brk read QNXBreakerB/LGOS1.St.stVal ST | val; }
alm()   { brk read QNXBreakerB/LGOS1.AlmCnt.stVal ST | val; }
wait_mms() { local i; for i in $(seq 1 20); do [ -n "$("$@" | val)" ] && return 0; sleep 0.5; done; return 1; }
# trip_cycle <label>: fault in, breaker must open; fault out, close over MMS.
trip_cycle() {
    # slm-a.xml starts the relay in normal mode; the test input needs test mode.
    relay operate QNXRelayA/LLN0.Mod 3 >/dev/null
    relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800 >/dev/null; sleep 0.5
    local p; p=$(pos)
    ok "$1: fault (800 A) -> breaker opened" "$(c '[ "$p" = "off (open)" ]')" "position: $p"
    relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 100 >/dev/null; sleep 0.5
    brk operate QNXBreakerB/XCBR1.Pos true >/dev/null; sleep 0.3
    p=$(pos)
    ok "$1: fault cleared, breaker closed over MMS" "$(c '[ "$p" = "on (closed)" ]')" "position: $p"
}
# kill_check <guest> <program>: SIGKILL it, slm must start a new process.
kill_check() {
    local g=$1 p=$2 old new
    old=$(gpid "$g" "$p")
    gssh "$g" "kill -9 $old"
    sleep 2
    new=$(gpid "$g" "$p")
    local rc=1
    [ -n "$new" ] && [ "$new" != "$old" ] && rc=0
    ok "guest ${g^^}: $p killed (pid $old), slm started it again (pid ${new:-none})" "$rc"
}

{
  echo "# $(date -u +%F) supervision test, development image, slm on both guests"
  echo "# slm restarts a program that exits or dies; it does not detect a hung one; nothing restarts slm."
  echo "# server-monitor (started by slm) kills a goose_guard that does not answer an unblock pulse within 500 ms."
  echo "## guest A (slm-a.xml)"; start_slm a
  echo "## guest B (slm-b.xml)"; start_slm b
  echo
} > "$OUT" 2>&1
sleep 2
wait_mms brk read QNXBreakerB/LGOS1.St.stVal ST || true
ok "start: breaker closed, GOOSE supervision healthy" "$(c '[ "$(pos)" = "on (closed)" ] && [ "$(st)" = true ]')"
trip_cycle "start"

# 1. goose_guard on A: the relay keeps running and reopens /dev/goose.
RPID=$(gpid a relay)
kill_check a goose_guard
sleep 1
ok "guest A: relay kept running (pid $RPID) and reopened /dev/goose" \
   "$(c '[ "$(gpid a relay)" = "$RPID" ] && gssh a "grep -q reopened /data/demo/log/relay.log"')"
trip_cycle "after the guard restart on A"
sleep 2.5   # let any alarm caused by the restart clear
ok "breaker supervision healthy after the guard restart on A (alarms so far: $(alm))" "$(c '[ "$(st)" = true ]')"

# 2. goose_guard on B: the breaker keeps running and reopens /dev/goose.
BPID=$(gpid b breaker)
kill_check b goose_guard
sleep 1
ok "guest B: breaker kept running (pid $BPID) and reopened /dev/goose" \
   "$(c '[ "$(gpid b breaker)" = "$BPID" ] && gssh b "grep -q reopened /data/demo/log/breaker.log"')"
trip_cycle "after the guard restart on B"
sleep 2.5
ok "breaker supervision healthy after the guard restart on B (alarms so far: $(alm))" "$(c '[ "$(st)" = true ]')"

# 3. relay
kill_check a relay
sleep 1
wait_mms relay read QNXRelayA/PTOC1.Op.general ST || true
ok "breaker accepted the restarted relay as a publisher restart" \
   "$(c 'gssh b "grep -q \"publisher restarted\" /data/demo/log/breaker.log"')"
trip_cycle "after the relay restart"

# 4. breaker: a new breaker process starts with its simulated position CLOSED.
kill_check b breaker
wait_mms brk read QNXBreakerB/XCBR1.Pos.stVal ST || true
sleep 1.5
ok "restarted breaker answers MMS, supervision healthy" "$(c '[ "$(st)" = true ]')" \
   "position after restart: $(pos) (simulated; a real breaker would read its auxiliary contacts)"
trip_cycle "after the breaker restart"

# 5. Drop all GOOSE frames to B for 4 s (link down on B's vtnet1).
A0=$(alm)
mon b 'set_link net1 off' >/dev/null; sleep 4
S=$(st); A1=$(alm)
ok "frames to B dropped 4 s: lost-GOOSE alarm raised" "$(c '[ "$S" = false ] && [ "$A1" -gt "$A0" ]')" "St=$S AlmCnt $A0 -> $A1"
mon b 'set_link net1 on' >/dev/null; sleep 2.5
ok "link restored: alarm cleared" "$(c '[ "$(st)" = true ]')"

# 6. Delay GOOSE frames to B: release them in bursts every 3 s.
A0=$(alm)
mon b 'object_add filter-buffer,id=delay1,netdev=net1,queue=rx,interval=3000000' >/dev/null
sleep 7
A1=$(alm)
mon b 'object_del delay1' >/dev/null; sleep 2.5
ok "frames to B delayed (released every 3 s, TAL 2 s): alarm raised, cleared afterwards" \
   "$(c '[ "$A1" -gt "$A0" ] && [ "$(st)" = true ]')" "AlmCnt $A0 -> $A1, St now $(st)"
trip_cycle "after the drop and delay tests"

# 7. A hung guard: goose_hang sends the test devctl (guard started with -H) with
# a 100 ms reply timeout. The guard stops serving and never replies; the
# kernel sends it an unblock pulse that it does not take; after 500 ms the
# kernel tells server-monitor, which sends SIGKILL; slm starts a new guard.
CHF=$(gssh a 'pidin -p goose_guard channels' | awk '/flags/ {print $3; exit}')
ok "guest A: the guard's channel has _NTO_CHF_UNBLOCK (flags 0x$CHF, bit 0x2)" \
   "$(c '[ -n "$CHF" ] && [ $(( 0x$CHF & 0x2 )) -ne 0 ]')"
# A guard started without -H (as on the production image) refuses the test
# devctl. It is started as a second guard on /dev/goose (the only path the
# policy lets the guard attach); new opens reach the newest attach, while the
# relay keeps its connection to slm's guard. Then it is stopped again.
gssh a "$RUN_GUARD < /dev/null > /data/demo/guard-noh.log 2>&1 & sleep 1; cat /data/demo/guard-noh.log" > "$WORK/guard-noh.out" 2>&1
H=$(gssh a '/data/demo/goose_hang' 2>&1 || true)
gssh a 'kill $(pidin -F "%a %N %A" | awk "\$2 ~ /goose_guard/ && !/-H/ {print \$1}")' >/dev/null 2>&1 || true
ok "a guard started without -H refuses the test hang request (EPERM)" \
   "$(c 'grep -q "serving /dev/goose" "$WORK/guard-noh.out" && [[ "$H" == *"refused the request"* ]]')" \
   "$(echo "$H" | grep 'devctl returned')"
sleep 1
hang_check() {   # hang_check <guest> <client program that must reopen /dev/goose>
    local g=$1 app=$2 old new out r0 r1
    old=$(gpid "$g" goose_guard)
    r0=$(gssh "$g" "grep -c reopened /data/demo/log/$app.log" || true)
    out=$(gssh "$g" '/data/demo/goose_hang' 2>&1 || true)
    sleep 2
    new=$(gpid "$g" goose_guard)
    ok "guest ${g^^}: guard (pid $old) hung on the test request; goose_hang saw it end" \
       "$(c '[[ "$out" == *"guard this program opened is gone"* ]]')" "$(echo "$out" | grep -E 'devctl returned|is gone|still serving')"
    ok "guest ${g^^}: server-monitor sent SIGKILL to the hung guard (slog2)" \
       "$(c 'gssh "$g" "slog2info -b server_monitor" | grep -q "Sent signal 9 to server $old"')"
    ok "guest ${g^^}: slm started a new guard (pid ${new:-none})" "$(c '[ -n "$new" ] && [ "$new" != "$old" ]')"
    sleep 1
    r1=$(gssh "$g" "grep -c reopened /data/demo/log/$app.log" || true)
    ok "guest ${g^^}: $app kept running and reopened /dev/goose" "$(c '[ "${r1:-0}" -gt "${r0:-0}" ]')"
}
hang_check a relay
trip_cycle "after the hung guard on A"
hang_check b breaker
trip_cycle "after the hung guard on B"
sleep 2.5
ok "breaker supervision healthy after both hung guards (alarms so far: $(alm))" "$(c '[ "$(st)" = true ]')"

# 8. A hung relay (SIGSTOP): slm does not restart it, server-monitor does not
# watch it (it has no clients waiting on it); the breaker alarms.
RPID=$(gpid a relay)
gssh a "kill -STOP $RPID"; sleep 3.5
ok "relay stopped with SIGSTOP: slm did not restart it (same pid), breaker alarm raised" \
   "$(c '[ "$(gpid a relay)" = "$RPID" ] && [ "$(st)" = false ]')" "slm restarts processes that exit; it does not detect a hung one"
gssh a "kill -CONT $RPID"; sleep 2
ok "relay resumed with SIGCONT: alarm cleared" "$(c '[ "$(st)" = true ]')"

# 9. Kill slm on A, then the relay: nothing restarts it.
SPID=$(gpid a slm)
gssh a "kill -9 $SPID"; sleep 1
RPID=$(gpid a relay)
gssh a "kill -9 $RPID"; sleep 3.5
ok "slm on A killed, then the relay killed: no new relay (supervision stops with slm)" \
   "$(c '[ -z "$(gpid a relay)" ] && [ "$(st)" = false ]')" "relay pid now: '$(gpid a relay)', breaker St=$(st)"

{
  echo "# slog2info -b slm (guest A)"; gssh a 'slog2info -b slm'
  echo; echo "# slog2info -b slm (guest B)"; gssh b 'slog2info -b slm'
  echo; echo "# slog2info -b server_monitor (guest A)"; gssh a 'slog2info -b server_monitor'
  echo; echo "# slog2info -b server_monitor (guest B)"; gssh b 'slog2info -b server_monitor'
  echo; echo "# /data/demo/log/relay.log (guest A, all relay processes)"; gssh a 'cat /data/demo/log/relay.log'
  echo; echo "# /data/demo/log/breaker.log (guest B, all breaker processes)"; gssh b 'cat /data/demo/log/breaker.log'
} > "$EV/supervise-slog2.txt" 2>&1
gssh b 'slay slm' >/dev/null 2>&1 || true
guests_down
scripts/notime.py fix "$OUT" "$EV/supervise-slog2.txt"

grep -E '^(PASS|FAIL)' "$OUT"
echo "$(grep -c '^PASS' "$OUT") pass, $FAILS fail -> $OUT"
[ "$FAILS" -eq 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
