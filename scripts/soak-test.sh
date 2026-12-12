#!/usr/bin/env bash
# Soak test (review stretch item T4), development image.
#   slm runs goose_guard + relay on A and goose_guard + breaker on B; the relay
#   publishes GOOSE all the time (1 s heartbeat). Every cycle the host injects
#   a fault over MMS (test mode), checks that the breaker opens, clears the
#   fault and closes the breaker (select, then operate). Every KILL_EVERY-th
#   cycle one planned fault, in turn: kill goose_guard A, kill the relay, kill
#   goose_guard B, kill the breaker, hang goose_guard A, hang goose_guard B.
#   A kill is SIGKILL; slm must start the program again. A hang is the test
#   request of goose_hang (guards run with -H, as in supervise-test):
#   server-monitor must kill the hung guard and slm start a new one.
# Pass criteria:
#   - every trip cycle opens and closes the breaker
#   - every planned kill or hang is followed by a restart (for a hang,
#     server-monitor's slog2 line names the old guard); no other pid changes
#     (no unplanned restarts)
#   - data memory (pidin %d) of each program instance does not grow by more
#     than MEM_SLACK_K between its second sample and its last
#   - no lost-GOOSE alarm in a cycle without a planned kill. A planned kill of
#     the relay or of either guard can stop GOOSE reaching the breaker for
#     longer than the TAL, so an alarm in that cycle is expected and counted.
#   - GOOSE sequence errors (sqNum gaps) in the breaker: at most one per planned
#     kill or hang of a goose_guard (a frame can be lost while the guard restarts)
# GOOSE_AUTH=1 runs both guards with GOOSE authentication (lib-guests.sh).
# Usage: scripts/soak-test.sh [minutes]     default 120
# Writes evidence/soak-test.txt (pass/fail and memory sizes; no times).
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
source scripts/lib-guests.sh
MIN="${1:-120}"
CYCLE_S="${CYCLE_S:-60}"
KILL_EVERY="${KILL_EVERY:-5}"
MEM_SLACK_K=64
OUT=evidence/soak-test.txt
M="$WORK/build/apps-host/mmsctl"
PCAP_A=""; PCAP_B=""
FAILS=0

relay() { "$M" 127.0.0.1 10102 "$@" 2>&1 || true; }
brk()   { "$M" 127.0.0.1 10103 "$@" 2>&1 || true; }
val()   { sed -n 's/.*\] = //p'; }
pos()   { brk read QNXBreakerB/XCBR1.Pos.stVal ST | val; }
fail()  { echo "FAIL  $*" >> "$OUT"; FAILS=$((FAILS + 1)); }
# "pid data" for each of our programs on guest g, one per line: "<name> <pid> <dataK>"
mem() {
    gssh "$1" 'pidin -F "%a %N %d"' | awk '$2 ~ /^(goose_guard|relay|breaker)$/ {
        n = $2; d = $3; m = 1
        if (d ~ /K$/) { sub(/K$/, "", d) } else if (d ~ /M$/) { sub(/M$/, "", d); m = 1024 } else { m = 1 / 1024 }
        printf "%s %s %d\n", n, $1, d * m }'
}

stage_apps relay breaker goose_guard goose_hang
guests_up >/dev/null
mkdir -p "$WORK/stage/soak"
slm_test_config a "$WORK/stage/soak/slm-a.xml" && slm_test_config b "$WORK/stage/soak/slm-b.xml" || { echo "slm_test_config failed"; exit 1; }
install_apps a "$WORK/stage/apps/relay" "$WORK/stage/apps/goose_guard" "$WORK/stage/apps/goose_hang" \
    "$QNX_TARGET/x86_64/usr/sbin/slm" "$SERVMON" "$WORK/stage/soak/slm-a.xml" >/dev/null
install_apps b "$WORK/stage/apps/breaker" "$WORK/stage/apps/goose_guard" "$WORK/stage/apps/goose_hang" \
    "$QNX_TARGET/x86_64/usr/sbin/slm" "$SERVMON" "$WORK/stage/soak/slm-b.xml" >/dev/null
start_slm a >/dev/null; start_slm b >/dev/null
sleep 3

{
  echo "# $(date -u +%F) soak test, development image, $MIN minutes, a trip cycle every $CYCLE_S s, a planned kill or hang every $KILL_EVERY cycles"
  echo "# GOOSE authentication: $([ "${GOOSE_AUTH:-0}" = 1 ] && echo "ON (GOOSE_AUTH=1, both guards with -k)" || echo OFF); guards run with the test hook -H for the hang cases"
  echo "# memory = pidin data size in KB per program instance (allowed growth $MEM_SLACK_K KB after the second sample)"
  echo
} > "$OUT"

declare -A FIRST LAST CNT PIDOF
VICTIMS=("a goose_guard" "a relay" "b goose_guard" "b breaker" "a hang" "b hang")
NCYC=$(( MIN * 60 / CYCLE_S )); KILLS=0; HANGS=0; TRIPS_OK=0; UNPLANNED=0; EXPALM=0
ALM0=$(brk read QNXBreakerB/LGOS1.AlmCnt.stVal ST | val)
for g in a b; do while read -r n p d; do PIDOF[$g.$n]=$p; done < <(mem $g); done

for ((i = 1; i <= NCYC; i++)); do
    t0=$SECONDS
    planned=""
    if (( i % KILL_EVERY == 0 )); then
        v=${VICTIMS[$(( (i / KILL_EVERY - 1) % ${#VICTIMS[@]} ))]}; g=${v% *}; n=${v#* }
        if [ "$n" = hang ]; then
            n=goose_guard; what=hang; HANGS=$((HANGS + 1)); old=${PIDOF[$g.$n]:-}
            H=$(gssh "$g" '/data/demo/goose_hang' 2>&1 || true)
            sleep 3
            [[ "$H" == *"is gone"* ]] || fail "cycle $i: goose_hang on ${g^^} did not see the guard end ($H)"
            gssh "$g" 'slog2info -b server_monitor' 2>/dev/null | grep -q "Sent signal 9 to server $old" \
                || fail "cycle $i: no server-monitor kill of guard pid $old on ${g^^} in slog2"
        else
            what=kill; KILLS=$((KILLS + 1))
            gssh "$g" "slay -s KILL $n" >/dev/null 2>&1 || true
            sleep 3
        fi
        planned="$g.$n"
    fi
    # pids: only the planned victim may change
    for g in a b; do
        while read -r n p d; do
            k="$g.$n"
            if [ "${PIDOF[$k]:-}" != "$p" ]; then
                if [ "$k" = "$planned" ]; then echo "cycle $i: planned $what of $n on ${g^^}, restarted (pid ${PIDOF[$k]} -> $p)" >> "$OUT"
                else fail "cycle $i: $n on ${g^^} restarted without a planned kill (pid ${PIDOF[$k]:-none} -> $p)"; UNPLANNED=$((UNPLANNED + 1)); fi
                PIDOF[$k]=$p
            fi
            CNT[$k.$p]=$(( ${CNT[$k.$p]:-0} + 1 ))
            [ "${CNT[$k.$p]}" -eq 2 ] && FIRST[$k.$p]=$d
            LAST[$k.$p]=$d
        done < <(mem $g)
    done
    [ -n "$planned" ] && [ "$(mem ${planned%%.*} | awk -v n="${planned#*.}" '$1 == n' | wc -l)" -ne 1 ] && fail "cycle $i: ${planned#*.} not running after its planned $what"
    [ -n "$planned" ] && ! grep -q "^cycle $i: planned $what" "$OUT" && fail "cycle $i: ${planned#*.} on ${g^^} kept its pid after the planned $what"
    # trip cycle
    relay operate QNXRelayA/LLN0.Mod 3 >/dev/null
    relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800 >/dev/null; sleep 0.5
    p1=$(pos)
    relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 100 >/dev/null; sleep 0.5
    brk operate QNXBreakerB/XCBR1.Pos true >/dev/null; sleep 0.3
    p2=$(pos)
    relay operate QNXRelayA/LLN0.Mod 1 >/dev/null
    if [ "$p1" = "off (open)" ] && [ "$p2" = "on (closed)" ]; then TRIPS_OK=$((TRIPS_OK + 1))
    else fail "cycle $i: trip cycle (open: '$p1', closed: '$p2')"; fi
    # lost-GOOSE alarms only around planned kills of the breaker's publisher path
    alm=$(brk read QNXBreakerB/LGOS1.AlmCnt.stVal ST | val)
    if [ -n "$planned" ]; then
        [ -n "$alm" ] && [ "$alm" != "$ALM0" ] && [ "$planned" != "b.breaker" ] && { echo "cycle $i: lost-GOOSE alarm after the planned $what (expected: no GOOSE while ${planned#*.} restarts)" >> "$OUT"; EXPALM=$((EXPALM + 1)); }
        ALM0=$alm
    elif [ -n "$alm" ] && [ "$alm" != "$ALM0" ]; then fail "cycle $i: lost-GOOSE alarm count $ALM0 -> $alm without a planned kill"; ALM0=$alm; fi
    sleep $(( CYCLE_S - (SECONDS - t0) > 0 ? CYCLE_S - (SECONDS - t0) : 0 ))
done

{
  echo
  echo "## memory per program instance (data KB: second sample -> last sample)"
  for k in "${!LAST[@]}"; do
      f=${FIRST[$k]:-}; l=${LAST[$k]}
      [ -z "$f" ] && { echo "$k: one sample only ($l)"; continue; }
      echo "$k: $f -> $l (${CNT[$k]} samples)"
  done | sort
} >> "$OUT"
for k in "${!LAST[@]}"; do
    f=${FIRST[$k]:-}; l=${LAST[$k]}
    [ -n "$f" ] && [ "$l" -gt $((f + MEM_SLACK_K)) ] && fail "memory of $k grew from $f to $l KB"
done
SUM=$(gssh b 'slay -s INT breaker' >/dev/null 2>&1; sleep 1; gssh b 'cat /data/demo/log/breaker.log' | grep 'SUMMARY' | tail -1)
gssh a 'slay slm' >/dev/null 2>&1; gssh b 'slay slm' >/dev/null 2>&1
guests_down
{
  echo
  echo "cycles: $NCYC, trip cycles passed: $TRIPS_OK, planned kills: $KILLS, planned hangs: $HANGS, unplanned restarts: $UNPLANNED, alarms after planned kills or hangs: $EXPALM"
  echo "last breaker summary before the end: ${SUM:-none (the breaker log starts again at each restart)}"
} >> "$OUT"
scripts/notime.py fix "$OUT"
SEQ=$(echo "$SUM" | sed -n 's/.*sequenceErrors=\([0-9]*\).*/\1/p')
GKILLS=$(grep -cE 'planned (kill|hang) of goose_guard' "$OUT")
[ -n "$SEQ" ] && [ "$SEQ" -le "$GKILLS" ] || fail "breaker sequence errors ${SEQ:-unknown}, more than the $GKILLS planned guard kills and hangs"
echo "$FAILS failures -> $OUT"
[ "$FAILS" -eq 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
