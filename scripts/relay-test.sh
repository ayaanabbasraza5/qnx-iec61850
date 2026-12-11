#!/usr/bin/env bash
# Relay and breaker test on two QNX guests (parts 1 and 2 of the relay stage).
#   guest A: relay   (MMS server on 102, GOOSE trip publisher on vtnet1)
#   guest B: breaker (GOOSE subscriber with TAL supervision, MMS server on 102)
#   host:    mmsctl  (MMS client; A is 127.0.0.1:10102, B is 127.0.0.1:10103)
# Part 1: inject a fault over MMS, check trip, breaker open, close refused while
#         tripped, fault cleared, breaker closed over MMS.
# Part 2: pause the relay with SIGSTOP for 3 s, check the breaker alarm over MMS
#         and in slog2, resume with SIGCONT, check the alarm clears.
# Writes evidence/relay-trip.txt, evidence/goose-alarm.txt, evidence/relay-run-{relay,breaker}.txt,
#   evidence/relay-run-slog2.txt, evidence/relay-run.pcap (vtnet1 of guest B), evidence/relay-run-tshark.txt,
#   evidence/trip-priorities.txt (pidin thread listings on both guests while the trip is active).
# No measured times are written (licence; scripts/notime.py strips clock times
# from the logs and sets capture times in the pcap to the frame number).
# Exit 0 only if every check passes.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
source scripts/lib-guests.sh
EV=evidence
M="$WORK/build/apps-host/mmsctl"
PCAP_A="$WORK/relay-run-a.pcap"
PCAP_B="$WORK/relay-run-b.pcap"
FAILS=0

[ -x "$M" ] || scripts/build-apps.sh host >/dev/null
[ -x "$WORK/build/apps-qnx/relay" ] || scripts/build-apps.sh qnx >/dev/null
stage_apps relay breaker goose_guard
guests_up
install_apps a "$WORK/stage/apps/relay" "$WORK/stage/apps/goose_guard"
install_apps b "$WORK/stage/apps/breaker" "$WORK/stage/apps/goose_guard"
start_guard a > /dev/null
start_guard b > /dev/null

# check <file> <description> <expected regex> <command...>: run, log, compare.
check() {
    local out=$1 desc=$2 want=$3; shift 3
    local res rc=0
    res=$("$@" 2>&1) || rc=$?
    if [[ "$res" =~ $want ]]; then
        printf 'PASS  %s\n      %s\n' "$desc" "$res" >> "$out"
    else
        printf 'FAIL  %s (expected /%s/, exit %d)\n      %s\n' "$desc" "$want" "$rc" "$res" >> "$out"
        FAILS=$((FAILS + 1))
    fi
}
relay() { "$M" 127.0.0.1 10102 "$@"; }
brk()   { "$M" 127.0.0.1 10103 "$@"; }

gssh b "exec $RUN_BREAKER" > "$EV/relay-run-breaker.txt" 2>&1 &
BRK=$!
sleep 1
gssh a "exec $RUN_RELAY" > "$EV/relay-run-relay.txt" 2>&1 &
REL=$!
sleep 3

T="$EV/relay-trip.txt"
{
  echo "# $(date -u +%F) relay (guest A) and breaker (guest B), GOOSE on vtnet1, MMS from the host"
  echo "# Each line: PASS/FAIL, what was checked, then the mmsctl output."
  echo "# Programs run as non-root with their own security type (policy/secpol.txt):"
  gssh a 'pidin -f an_' | grep -E 'goose_guard|relay' | sed 's/^/#   A /'
  gssh b 'pidin -f an_' | grep -E 'goose_guard|breaker' | sed 's/^/#   B /'
  echo
} > "$T"
check "$T" "relay not tripped at start"       '= false'          relay read QNXRelayA/PTOC1.Op.general ST
check "$T" "breaker closed at start"          'on \(closed\)'    brk read QNXBreakerB/XCBR1.Pos.stVal ST
check "$T" "GOOSE supervision healthy"        '= true'           brk read QNXBreakerB/LGOS1.St.stVal ST
check "$T" "threshold is 500 A"               '= 500'            relay read QNXRelayA/PTOC1.StrVal.setMag.f SP
check "$T" "inject fault: write 800 A"        ' ok$'             relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800
sleep 0.5
check "$T" "relay tripped"                    '= true'           relay read QNXRelayA/PTOC1.Op.general ST
check "$T" "relay trip count 1"               '= 1$'             relay read QNXRelayA/PTOC1.OpCnt.stVal ST
check "$T" "breaker opened by GOOSE trip"     'off \(open\)'     brk read QNXBreakerB/XCBR1.Pos.stVal ST
check "$T" "breaker operation count 1"        '= 1$'             brk read QNXBreakerB/XCBR1.OpCnt.stVal ST
PF='%a %b %h %p %J %B'
{
  echo "# $(date -u +%F) thread priorities while the trip is active (pidin -F '$PF')"
  echo "# Trip path: relay 'protection' thread (A) -> write() to /dev/goose -> goose_guard (A) -> BPF ->"
  echo "# wire -> goose_guard (B) BPF input pulse -> breaker 'goose-rx' thread (B) -> open."
  echo "# 'f' = SCHED_FIFO, 'r' = round robin. Threads named 1, 2 are main and the library's MMS server thread."
  echo "# A server thread shows the priority of the last message or pulse it handled (QNX priority"
  echo "# inheritance); the guard's own base priority and its BPF pulse priority are both 40 (-P)."
  echo "## guest A: relay"; gssh a "pidin -p relay -F '$PF'"
  echo "## guest A: goose_guard"; gssh a "pidin -p goose_guard -F '$PF'"
  echo "## guest B: breaker"; gssh b "pidin -p breaker -F '$PF'"
  echo "## guest B: goose_guard"; gssh b "pidin -p goose_guard -F '$PF'"
} > "$EV/trip-priorities.txt" 2>&1
grep -q 'protection  *40f' "$EV/trip-priorities.txt" && grep -q 'goose-rx  *40f' "$EV/trip-priorities.txt" \
  && printf 'PASS  trip path threads at SCHED_FIFO 40 (relay protection, breaker goose-rx; trip-priorities.txt)\n' >> "$T" \
  || { printf 'FAIL  trip path threads not at SCHED_FIFO 40 (trip-priorities.txt)\n' >> "$T"; FAILS=$((FAILS + 1)); }
[ "$(grep -A2 'goose_guard$' "$EV/trip-priorities.txt" | grep -c ' 40f ')" -eq 2 ] \
  && printf 'PASS  goose_guard thread at SCHED_FIFO 40 on both guests\n' >> "$T" \
  || { printf 'FAIL  goose_guard not at SCHED_FIFO 40 on both guests\n' >> "$T"; FAILS=$((FAILS + 1)); }
check "$T" "close refused while trip active"  'refused'          brk operate QNXBreakerB/XCBR1.Pos true
check "$T" "breaker still open"               'off \(open\)'     brk read QNXBreakerB/XCBR1.Pos.stVal ST
check "$T" "clear fault: write 100 A"         ' ok$'             relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 100
sleep 0.5
check "$T" "relay trip cleared"               '= false'          relay read QNXRelayA/PTOC1.Op.general ST
check "$T" "breaker stays open after clear"   'off \(open\)'     brk read QNXBreakerB/XCBR1.Pos.stVal ST
check "$T" "close breaker over MMS"           'ctlVal=true ok'   brk operate QNXBreakerB/XCBR1.Pos true
check "$T" "breaker closed"                   'on \(closed\)'    brk read QNXBreakerB/XCBR1.Pos.stVal ST
check "$T" "last stNum seen by breaker is 3"  '= 3$'             brk read QNXBreakerB/LGOS1.LastStNum.stVal ST
FAILS_TRIP=$FAILS

A="$EV/goose-alarm.txt"
{
  echo "# $(date -u +%F) GOOSE supervision: relay paused with SIGSTOP for 3 s, then SIGCONT"
  echo "# TAL of the trip message is 2000 ms (2 x 1000 ms heartbeat). The breaker checks it every 10 ms."
  echo
} > "$A"
check "$A" "no alarm before the pause"        '= 0$'             brk read QNXBreakerB/LGOS1.AlmCnt.stVal ST
gssh a 'slay -s STOP relay' || true   # slay exits with the number of processes signalled
echo "      relay stopped (SIGSTOP)" >> "$A"
sleep 3
check "$A" "supervision reports lost GOOSE"   '= false'          brk read QNXBreakerB/LGOS1.St.stVal ST
check "$A" "alarm count 1"                    '= 1$'             brk read QNXBreakerB/LGOS1.AlmCnt.stVal ST
gssh a 'slay -s CONT relay' || true
echo "      relay resumed (SIGCONT)" >> "$A"
sleep 1
check "$A" "supervision healthy again"        '= true'           brk read QNXBreakerB/LGOS1.St.stVal ST
check "$A" "breaker position unchanged"       'on \(closed\)'    brk read QNXBreakerB/XCBR1.Pos.stVal ST
sleep 2

# Stop the programs (SIGINT prints their summary), collect slog2, stop guests.
gssh a 'slay -s INT relay' || true
gssh b 'slay -s INT breaker' || true
wait "$REL" "$BRK" 2>/dev/null || true
{
  echo "# slog2info -b relay (guest A)"; gssh a 'slog2info -b relay'
  echo; echo "# slog2info -b breaker (guest B)"; gssh b 'slog2info -b breaker'
} > "$EV/relay-run-slog2.txt" 2>&1
grep -q 'ALARM GOOSE lost' "$EV/relay-run-slog2.txt" && echo "PASS  slog2 has the ALARM line (relay-run-slog2.txt)" >> "$A" \
  || { echo "FAIL  slog2 has no ALARM line" >> "$A"; FAILS=$((FAILS + 1)); }
grep -q 'supervision OK again' "$EV/relay-run-slog2.txt" && echo "PASS  slog2 has the alarm-cleared line" >> "$A" \
  || { echo "FAIL  slog2 has no alarm-cleared line" >> "$A"; FAILS=$((FAILS + 1)); }
guests_down

tshark -r "$PCAP_B" -2 -R goose -w "$EV/relay-run.pcap" 2>/dev/null
scripts/notime.py pcap "$EV/relay-run.pcap" "$EV/relay-run.pcap"
{
  echo "# tshark $(tshark --version | head -1 | awk '{print $3}' | sed 's/\.$//'); vtnet1 of guest B; sha256 $(sha256sum "$EV/relay-run.pcap" | cut -c1-64)"
  echo "# Capture times in the pcap are replaced by the frame number (scripts/notime.py)."
  echo "## Frames: stNum, sqNum, trip (boolean), TAL"
  tshark -r "$EV/relay-run.pcap" -T fields -E header=y -e frame.number \
      -e goose.stNum -e goose.sqNum -e goose.boolean -e goose.timeAllowedtoLive 2>/dev/null
  echo
  echo "## Full decode of the trip frame (stNum 2, sqNum 0)"
  tshark -r "$EV/relay-run.pcap" -Y 'goose.stNum==2 && goose.sqNum==0' -O vlan,goose 2>/dev/null
} > "$EV/relay-run-tshark.txt"

scripts/notime.py fix "$T" "$A" "$EV"/relay-run-{relay,breaker,slog2,tshark}.txt "$EV/trip-priorities.txt"
echo "part 1 (trip): $(grep -c '^PASS' "$T") pass, $FAILS_TRIP fail  -> $T"
echo "part 2 (alarm): $(grep -c '^PASS' "$A") pass, $((FAILS - FAILS_TRIP)) fail  -> $A"
[ "$FAILS" -eq 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
