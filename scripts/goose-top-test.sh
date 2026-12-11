#!/usr/bin/env bash
# goose_top test (review stretch item), development image.
#   guest A: goose_guard + relay; guest B: goose_guard + breaker + goose_top.
#   goose_top runs on B under the breaker's uid and type (read access to
#   /dev/goose) and prints one screen per check (-n 1).
# Checks: the relay's APPID 0x3001 is listed with its TAL (2000 ms) and
# "in TAL: yes"; after the relay is stopped (SIGSTOP) for longer than the TAL
# it shows "NO"; after SIGCONT "yes" again; a replayed old frame from the host
# (scripts/inject/goose_inject.py, our own QEMU network only) raises the
# APPID's dropped count.
# Writes evidence/goose-top.txt (the screens; no times are shown).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
source scripts/lib-guests.sh
OUT=evidence/goose-top.txt
PCAP_A=""; PCAP_B="$WORK/goose-top-b.pcap"
FAILS=0
TOP="on -T breaker_t -u 1103:1100 /data/demo/goose_top -n 1"
ok() { if [ "$2" -eq 0 ]; then echo "PASS  $1" >> "$OUT"; else echo "FAIL  $1" >> "$OUT"; FAILS=$((FAILS + 1)); fi; }
c()  { if eval "$1"; then echo 0; else echo 1; fi; }
row() { echo "$1" | awk '$1 == "0x3001"'; }

stage_apps relay breaker goose_guard goose_top
guests_up >/dev/null
install_apps a "$WORK/stage/apps/relay" "$WORK/stage/apps/goose_guard" >/dev/null
install_apps b "$WORK/stage/apps/breaker" "$WORK/stage/apps/goose_guard" "$WORK/stage/apps/goose_top" >/dev/null
start_guard a >/dev/null; start_guard b >/dev/null
gssh b "exec $RUN_BREAKER" > "$WORK/goose-top-breaker.txt" 2>&1 &
BRK=$!
gssh a "exec $RUN_RELAY" > "$WORK/goose-top-relay.txt" 2>&1 &
REL=$!
sleep 4

echo "# $(date -u +%F) goose_top on guest B (uid 1103, type breaker_t), one screen per check" > "$OUT"
S1=$(gssh b "$TOP" 2>&1)
{ echo; echo "## relay running"; echo "$S1"; } >> "$OUT"
ok "relay running: APPID 0x3001 listed, TAL 2000 ms, in TAL" "$(c '[[ "$(row "$S1")" =~ \ yes\ +2000\  ]]')"

gssh a 'slay -s STOP relay' >/dev/null || true
sleep 3
S2=$(gssh b "$TOP" 2>&1)
{ echo; echo "## relay stopped (SIGSTOP) for longer than its TAL"; echo "$S2"; } >> "$OUT"
ok "relay stopped longer than the TAL: 0x3001 shows NO" "$(c '[[ "$(row "$S2")" =~ \ NO\ +2000\  ]]')"

gssh a 'slay -s CONT relay' >/dev/null || true
sleep 2
S3=$(gssh b "$TOP" 2>&1)
{ echo; echo "## relay resumed (SIGCONT)"; echo "$S3"; } >> "$OUT"
ok "relay resumed: 0x3001 in TAL again" "$(c '[[ "$(row "$S3")" =~ \ yes\ +2000\  ]]')"

D0=$(row "$S3" | awk '{print $NF}')
python3 -I scripts/inject/goose_inject.py replay "$PCAP_B" 1 0 >> "$OUT.inject" 2>&1 || true
sleep 1
S4=$(gssh b "$TOP" 2>&1)
D1=$(row "$S4" | awk '{print $NF}')
{ echo; echo "## after one replayed old frame (stNum 1, sqNum 0) from the host"; echo "$S4"; } >> "$OUT"
ok "replayed old frame counted as dropped for 0x3001 ($D0 -> $D1)" "$(c '[ -n "$D1" ] && [ "$D1" -gt "${D0:-0}" ]')"

gssh a 'slay -s INT relay' >/dev/null 2>&1 || true
gssh b 'slay -s INT breaker' >/dev/null 2>&1 || true
wait "$REL" "$BRK" 2>/dev/null || true
rm -f "$OUT.inject"
guests_down
scripts/notime.py fix "$OUT"
grep -E '^(PASS|FAIL)' "$OUT"
[ "$FAILS" -eq 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
