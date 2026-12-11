#!/usr/bin/env bash
# MMS access-control test (review item S4), development image.
#   relay and breaker run with -a (ACSE password from /data/demo/mms.pw); the
#   relay starts in normal mode (LLN0.Mod = 1). Checks, all over MMS from the host:
#   - no password or a wrong password: association refused (relay and breaker)
#   - normal mode: the settings (StrVal, OpDlTmms) and the test input (SimA) are
#     read-only; the relay does not trip
#   - LLN0.Mod = 3 (test): the test input is accepted, the relay trips, the
#     breaker opens; LLN0.Mod values other than 1 and 3 are refused
#   - XCBR1.Pos is select-before-operate with enhanced security: an operate
#     without a select is refused, select + operate closes the breaker
#   - back to LLN0.Mod = 1: the test input is read-only again and reset to 0 A
# The password crosses the QEMU user network in clear text (no TLS).
# Writes evidence/access-test.txt. Pass/fail only.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
source scripts/lib-guests.sh
EV=evidence
OUT="$EV/access-test.txt"
M="$WORK/build/apps-host/mmsctl"
FAILS=0
PCAP_A=""; PCAP_B=""
[ -x "$M" ] || scripts/build-apps.sh host >/dev/null

c()  { if eval "$1"; then echo 0; else echo 1; fi; }
ok() {
    if [ "$2" -eq 0 ]; then printf 'PASS  %s\n' "$1" >> "$OUT"; else printf 'FAIL  %s\n' "$1" >> "$OUT"; FAILS=$((FAILS + 1)); fi
    [ -n "${3:-}" ] && printf '      %s\n' "$3" >> "$OUT"
    return 0
}
relay()   { "$M" 127.0.0.1 10102 "$@" 2>&1 || true; }
brk()     { "$M" 127.0.0.1 10103 "$@" 2>&1 || true; }
nopw()    { env -u MMS_PASSWORD "$M" "$@" 2>&1 || true; }
wrongpw() { MMS_PASSWORD="not-the-password" "$M" "$@" 2>&1 || true; }
val()     { sed -n 's/.*\] = //p'; }
pos()     { brk read QNXBreakerB/XCBR1.Pos.stVal ST | val; }
op()      { relay read QNXRelayA/PTOC1.Op.general ST | val; }

stage_apps relay breaker goose_guard
guests_up
install_apps a "$WORK/stage/apps/relay" "$WORK/stage/apps/goose_guard" >/dev/null
install_apps b "$WORK/stage/apps/breaker" "$WORK/stage/apps/goose_guard" >/dev/null
start_guard a >/dev/null; start_guard b >/dev/null
gssh b "exec $RUN_BREAKER" > "$WORK/access-breaker.txt" 2>&1 &
BRK=$!
sleep 1
gssh a "exec $RUN_RELAY_NORMAL" > "$WORK/access-relay.txt" 2>&1 &
REL=$!
sleep 3

{
  echo "# $(date -u +%F) MMS access control, development image"
  echo "# relay and breaker started with -a /data/demo/mms.pw; relay in normal mode (no -T)."
  echo "# The ACSE password crosses the network in clear text (no TLS)."
  echo
} > "$OUT"

R=$(nopw 127.0.0.1 10102 read QNXRelayA/PTOC1.Op.general ST)
ok "relay: no password -> association refused" "$(c '[[ "$R" == *"connect"*"failed"* ]]')" "$R"
R=$(wrongpw 127.0.0.1 10102 read QNXRelayA/PTOC1.Op.general ST)
ok "relay: wrong password -> association refused" "$(c '[[ "$R" == *"connect"*"failed"* ]]')" "$R"
R=$(nopw 127.0.0.1 10103 read QNXBreakerB/XCBR1.Pos.stVal ST)
ok "breaker: no password -> association refused" "$(c '[[ "$R" == *"connect"*"failed"* ]]')" "$R"
R=$(wrongpw 127.0.0.1 10103 read QNXBreakerB/XCBR1.Pos.stVal ST)
ok "breaker: wrong password -> association refused" "$(c '[[ "$R" == *"connect"*"failed"* ]]')" "$R"

MODE=$(relay read QNXRelayA/LLN0.Mod.stVal ST | val); BEH=$(relay read QNXRelayA/LLN0.Beh.stVal ST | val)
ok "with the password: relay in normal mode (LLN0.Mod 1, Beh 1), breaker closed" \
   "$(c '[ "$MODE" = 1 ] && [ "$BEH" = 1 ] && [ "$(pos)" = "on (closed)" ]')" "Mod=$MODE Beh=$BEH"

R1=$(relay write QNXRelayA/PTOC1.StrVal.setMag.f SP float 100)
R2=$(relay write QNXRelayA/PTOC1.OpDlTmms.setMag.i SP int 0)
ok "normal mode: settings StrVal and OpDlTmms are read-only" \
   "$(c '[[ "$R1" == *failed* ]] && [[ "$R2" == *failed* ]] && [ "$(relay read QNXRelayA/PTOC1.StrVal.setMag.f SP | val)" = 500.000000 ]')" "$R1 | $R2"
R=$(relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800)
sleep 0.5
ok "normal mode: test input SimA refused, relay did not trip" "$(c '[[ "$R" == *failed* ]] && [ "$(op)" = false ]')" "$R"

R=$(relay operate QNXRelayA/LLN0.Mod 5)
ok "LLN0.Mod = 5 refused (only 1 and 3)" "$(c '[[ "$R" == *refused* ]]')" "$R"
R=$(relay operate QNXRelayA/LLN0.Mod 3)
BEH=$(relay read QNXRelayA/LLN0.Beh.stVal ST | val)
ok "LLN0.Mod = 3: relay in test mode (Beh 3)" "$(c '[[ "$R" == *ok* ]] && [ "$BEH" = 3 ]')" "$R; Beh=$BEH"
R=$(relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800)
sleep 0.5
ok "test mode: SimA 800 A accepted (virtual secondary injection), relay tripped, breaker opened" \
   "$(c '[[ "$R" == *ok* ]] && [ "$(op)" = true ] && [ "$(pos)" = "off (open)" ]')" "$R"
relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 100 >/dev/null
sleep 0.5

R=$(brk operate-noselect QNXBreakerB/XCBR1.Pos true)
ok "breaker: operate without select refused (SBO with enhanced security), still open" \
   "$(c '[[ "$R" == *refused* ]] && [ "$(pos)" = "off (open)" ]')" "$R"
R=$(brk operate QNXBreakerB/XCBR1.Pos true)
ok "breaker: select + operate closed it" "$(c '[[ "$R" == *"ok (after select)"* ]] && [ "$(pos)" = "on (closed)" ]')" "$R"

R=$(relay operate QNXRelayA/LLN0.Mod 1)
SIM=$(relay read QNXRelayA/GGIO1.SimA.setMag.f SP | val)
R2=$(relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800)
sleep 0.5
ok "LLN0.Mod = 1: test input reset to 0 A and read-only again, no trip" \
   "$(c '[[ "$R" == *ok* ]] && [ "$SIM" = 0.000000 ] && [[ "$R2" == *failed* ]] && [ "$(op)" = false ]')" "SimA=$SIM; $R2"

gssh a 'slay -s INT relay' >/dev/null 2>&1 || true
gssh b 'slay -s INT breaker' >/dev/null 2>&1 || true
wait "$REL" "$BRK" 2>/dev/null || true
ok "relay log: refused writes and associations logged" \
   "$(c 'grep -q "MMS write of SimA refused" "$WORK/access-relay.txt" && grep -q "MMS association refused: no password" "$WORK/access-relay.txt" && grep -q "MMS association refused: wrong password" "$WORK/access-relay.txt"')"
ok "breaker log: refused associations logged" \
   "$(c 'grep -q "MMS association refused" "$WORK/access-breaker.txt"')"
{
  echo; echo "# relay output (guest A)"; cat "$WORK/access-relay.txt"
  echo; echo "# breaker output (guest B)"; cat "$WORK/access-breaker.txt"
} >> "$OUT"
guests_down
scripts/notime.py fix "$OUT"

grep -E '^(PASS|FAIL)' "$OUT"
echo "$(grep -c '^PASS' "$OUT") pass, $FAILS fail -> $OUT"
[ "$FAILS" -eq 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
