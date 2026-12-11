#!/usr/bin/env bash
# Self-healing test (part 3 of the relay stage).
#   guest A: slm (QNX System Launch Manager, from the SDP) starts the relay and
#            restarts it when it dies (scripts/guest/relay-slm.xml).
#   guest B: breaker, logs the gap between valid GOOSE messages.
# The relay is killed with SIGKILL $KILLS times, $SPACING s apart.
# Measured, in QEMU on this host (not a real-time performance claim):
#   on A: SIGKILL death seen by slm -> relay's first GOOSE message after restart
#         (slog2 timestamps on A, 1 ms resolution)
#   on B: gap between the last message before the kill and the first one after
#         (CLOCK_MONOTONIC on B); this includes the time since the last heartbeat.
# Writes evidence/selfheal.txt, evidence/selfheal-slog2.txt, evidence/selfheal-breaker.txt,
#   evidence/selfheal.pcap (vtnet1 of guest B) and evidence/selfheal-tshark.txt.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
source scripts/lib-guests.sh
EV=evidence
M="$WORK/build/apps-host/mmsctl"
KILLS=${KILLS:-3}
SPACING=${SPACING:-5}
PCAP_A=""
PCAP_B="$WORK/selfheal-b.pcap"
OUT="$EV/selfheal.txt"
FAILS=0

[ -x "$M" ] || scripts/build-apps.sh host >/dev/null
stage_apps relay breaker goose_guard
guests_up
install_apps a "$WORK/stage/apps/relay" "$WORK/stage/apps/goose_guard" "$QNX_TARGET/x86_64/usr/sbin/slm" scripts/guest/relay-slm.xml
install_apps b "$WORK/stage/apps/breaker" "$WORK/stage/apps/goose_guard"
start_guard a > /dev/null
start_guard b > /dev/null

gssh b "exec $RUN_BREAKER" > "$EV/selfheal-breaker.txt" 2>&1 &
BRK=$!
sleep 1
gssh a "rm -f /data/demo/log/relay.log; $RUN_SLM < /dev/null > /data/demo/slm.out 2>&1 &"
sleep 3

{
  echo "# $(date -u +%FT%TZ) self-healing: slm restarts the relay; relay killed $KILLS times with SIGKILL"
  echo "# slm: $(gssh a 'ls -l /data/demo/slm' | awk '{print $5" bytes"}') copied from \$QNX_TARGET/x86_64/usr/sbin/slm (SDP 8.0)"
  echo "# slm config (scripts/guest/relay-slm.xml): repair=restart, relay as uid 1102 type relay_t; slm -R 20/min, type slm_t"
  echo "## processes before the first kill"
  gssh a 'pidin -f an_' | grep -E 'slm|relay'
  echo
} > "$OUT"

for i in $(seq 1 "$KILLS"); do
    pid=$(gssh a 'pidin -f an' | awk '/data\/demo\/relay/ {print $1; exit}')
    gssh a "kill -9 $pid"
    echo "kill $i: SIGKILL to relay pid $pid at $(date -u +%T)" >> "$OUT"
    sleep "$SPACING"
done
echo >> "$OUT"
echo "## processes after the last restart" >> "$OUT"
gssh a 'pidin -f an_' | grep -E 'slm|relay' >> "$OUT"
echo >> "$OUT"

res=$("$M" 127.0.0.1 10102 read QNXRelayA/PTOC1.Op.general ST 2>&1 || true)
if [[ "$res" == *"= false"* ]]; then echo "PASS  MMS on the restarted relay answers: $res" >> "$OUT"
else echo "FAIL  MMS on the restarted relay: $res" >> "$OUT"; FAILS=$((FAILS + 1)); fi
almcnt=$("$M" 127.0.0.1 10103 read QNXBreakerB/LGOS1.AlmCnt.stVal ST 2>&1 || true)
maxgap=$("$M" 127.0.0.1 10103 read QNXBreakerB/LGOS1.MaxGapms.stVal ST 2>&1 || true)

gssh b 'slay -s INT breaker' || true   # slay exits with the number of processes signalled
wait "$BRK" 2>/dev/null || true
{
  echo "# slog2info -b slm (guest A)"; gssh a 'slog2info -b slm'
  echo; echo "# slog2info -b relay (guest A, all relay processes)"; gssh a 'slog2info -b relay'
} > "$EV/selfheal-slog2.txt" 2>&1
gssh a 'slay slm' >/dev/null 2>&1 || true   # slay exits with the number of processes signalled
guests_down

# Delay on A: each slm 'terminated by uncaught signal' line -> the next "first GOOSE message sent" line.
to_ms() { awk '{split($3,t,":"); printf "%d\n", (t[1]*3600 + t[2]*60 + t[3]) * 1000 + 0.5}'; }
mapfile -t deaths < <(grep 'terminated by uncaught signal' "$EV/selfheal-slog2.txt" | to_ms)
mapfile -t firsts < <(grep 'first GOOSE message sent' "$EV/selfheal-slog2.txt" | to_ms)
mapfile -t gaps < <(grep -o 'publisher restarted .*gap [0-9]* ms' "$EV/selfheal-breaker.txt" | grep -o 'gap [0-9]*' | awk '{print $2}')
{
  echo "## Measured in QEMU on this host (not a real-time performance claim)"
  echo "kill  slm death -> first GOOSE after restart (A, slog2)   gap seen by breaker (B)"
  for i in $(seq 0 $((KILLS - 1))); do
      d="?"; [ -n "${deaths[$i]:-}" ] && [ -n "${firsts[$((i + 1))]:-}" ] && d=$(( firsts[i + 1] - deaths[i] ))
      printf '%-5s %-52s %s\n' $((i + 1)) "${d} ms" "${gaps[$i]:-?} ms"
  done
  echo "TAL of the trip message: 2000 ms; breaker alarms during the test: $almcnt"
  echo "largest gap between valid messages on B: $maxgap"
  echo
} >> "$OUT"

n_death=${#deaths[@]}; n_first=${#firsts[@]}; n_gap=${#gaps[@]}
[ "$n_death" -eq "$KILLS" ] && echo "PASS  slm saw $n_death deaths" >> "$OUT" || { echo "FAIL  slm saw $n_death deaths, expected $KILLS" >> "$OUT"; FAILS=$((FAILS + 1)); }
[ "$n_first" -eq $((KILLS + 1)) ] && echo "PASS  relay started $n_first times (1 + $KILLS restarts)" >> "$OUT" || { echo "FAIL  relay started $n_first times" >> "$OUT"; FAILS=$((FAILS + 1)); }
[ "$n_gap" -eq "$KILLS" ] && echo "PASS  breaker saw $n_gap publisher restarts" >> "$OUT" || { echo "FAIL  breaker saw $n_gap publisher restarts" >> "$OUT"; FAILS=$((FAILS + 1)); }
grep -q 'sequenceErrors=0' "$EV/selfheal-breaker.txt" && echo "PASS  no GOOSE sequence errors on B" >> "$OUT" || { echo "FAIL  sequence errors on B" >> "$OUT"; FAILS=$((FAILS + 1)); }

tshark -r "$PCAP_B" -2 -R goose -w "$EV/selfheal.pcap" 2>/dev/null
{
  echo "# tshark $(tshark --version | head -1 | awk '{print $3}' | sed 's/\.$//'); vtnet1 of guest B; sha256 $(sha256sum "$EV/selfheal.pcap" | cut -c1-64)"
  echo "## Frames where stNum/sqNum restart at 1/0 (first message of each relay process), with the gap before them"
  tshark -r "$EV/selfheal.pcap" -T fields -E header=y -e frame.number -e goose.stNum -e goose.sqNum \
      -e frame.time_relative -e frame.time_delta 2>/dev/null | awk 'NR==1 || ($2==1 && $3==0)'
} > "$EV/selfheal-tshark.txt"

cat "$OUT" | sed -n '/## Measured/,$p'
[ "$FAILS" -eq 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
