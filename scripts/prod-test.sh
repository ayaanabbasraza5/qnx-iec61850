#!/usr/bin/env bash
# Production image test (review item 1), from outside the guests only.
#   Builds the production images (scripts/build-image.sh prod-a, prod-b): no
#   sshd; at boot slm starts goose_guard, waits for /dev/goose, then the relay
#   (A) or the breaker (B). The host then uses only what an outside observer
#   has: the serial console log, MMS on the forwarded port, and a capture of
#   the GOOSE network (QEMU filter-dump on B's vtnet1).
# Checks: boot-time security probe on the console, ssh refused, fault in over
# MMS, trip out on the wire, breaker opens over MMS, close over MMS.
# Writes evidence/prod-test.txt, evidence/prod-console-{a,b}.txt,
# evidence/prod.pcap and evidence/prod-tshark.txt. Pass/fail only.
# GOOSE authentication is on by default in the production images
# (scripts/build-image.sh); GOOSE_AUTH=0 builds and tests them without it.
# With it on there are more checks: both consoles show the guard's
# authentication line with the host key's id; every relay frame in the
# capture carries the extension and goose_inject.py verify accepts it; a
# forged unsigned trip from the host does not open the breaker, and a real
# trip afterwards still does. Then guest B is rebooted with the same disk:
# its console must show the guard loading the saved replay state file, and
# the relay must not be locked out. (scripts/test-all.sh with GOOSE_AUTH=1 moves
# the evidence of its run to evidence/auth-on/.)
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
source scripts/lib-guests.sh
EV=evidence
AUTH="${GOOSE_AUTH:-1}"   # production default: on
export GOOSE_AUTH="$AUTH"  # build-image.sh builds the same
GOOSE_KEY_FILE="${GOOSE_KEY_FILE:-$WORK/goose-auth/goose.key}"
INJ=scripts/inject/goose_inject.py
OUT="$EV/prod-test.txt"
M="$WORK/build/apps-host/mmsctl"
PCAP_B="$WORK/prod-b.pcap"
FAILS=0
[ -x "$M" ] || scripts/build-apps.sh host >/dev/null

c()  { if eval "$1"; then echo 0; else echo 1; fi; }
ok() {
    if [ "$2" -eq 0 ]; then printf 'PASS  %s\n' "$1" >> "$OUT"; else printf 'FAIL  %s\n' "$1" >> "$OUT"; FAILS=$((FAILS + 1)); fi
    [ -n "${3:-}" ] && printf '      %s\n' "$3" >> "$OUT"
    return 0
}
relay() { "$M" 127.0.0.1 10102 "$@" 2>&1 || true; }
brk()   { "$M" 127.0.0.1 10103 "$@" 2>&1 || true; }
val()   { sed -n 's/.*\] = //p'; }
pos()   { brk read QNXBreakerB/XCBR1.Pos.stVal ST | val; }
prod()  { ( unset SSH_PORT MMS_PORT STATE_DIR VM_DIR; IMAGE=prod GUEST=$1 "${@:2}" ); }

if [ "${SKIP_BUILD:-0}" != 1 ]; then
    scripts/build-image.sh prod-a > "$WORK/build-prod-a.log" 2>&1
    scripts/build-image.sh prod-b > "$WORK/build-prod-b.log" 2>&1
fi
guests_down
prod a scripts/stop-qemu.sh >/dev/null 2>&1 || true
prod b scripts/stop-qemu.sh >/dev/null 2>&1 || true
rm -f "$PCAP_B"
prod a env GOOSE_NET="$GOOSE_NETSPEC" GOOSE_MAC=52:54:00:61:85:0a scripts/start-qemu.sh
prod b env GOOSE_NET="$GOOSE_NETSPEC" GOOSE_MAC=52:54:00:61:85:0b GOOSE_PCAP="$PCAP_B" scripts/start-qemu.sh
CA="$WORK/vm-prod-a/output/console.log"; CB="$WORK/vm-prod-b/output/console.log"

{
  echo "# $(date -u +%F) production images: no sshd, slm starts server-monitor and goose_guard, then the relay (A) / breaker (B)"
  echo "# Observed from outside only: serial console log, MMS on 127.0.0.1:10102/10103, GOOSE capture."
  if [ "$AUTH" = 1 ]; then
      echo "# GOOSE authentication on (the production default): goose_guard -k in slm.xml, key in the image (uid 1101, mode 400)."
  else
      echo "# GOOSE authentication off (GOOSE_AUTH=0)."
  fi
  echo
} > "$OUT"

for g in a b; do
    con="$WORK/vm-prod-$g/output/console.log"
    ok "guest ${g^^}: console shows the disclaimer and slm start" \
       "$(c 'grep -q "Demonstration only. Not for use in a real substation" "$con" && grep -q "starting slm" "$con"')"
    ok "guest ${g^^}: startup script has no sshd step (console shows none)" "$(c '! grep -q "Starting sshd" "$con"')"
    P=$(sed -n '/supervised programs/,/net_probe as root/p' "$con" | tr -d '\r')
    ok "guest ${g^^}: at boot slm started server-monitor (uid 1104, server_monitor_t) and goose_guard (uid 1101)" \
       "$(c '[[ "$P" =~ 1104\ +server_monitor_t\ +server-monitor ]] && [[ "$P" =~ 1101\ +goose_guard_t\ +goose_guard ]]')"
    P=$(sed -n '/net_probe as root, type intruder_t/,/net_probe as uid 1102/p' "$con" | tr -d '\r')
    ok "guest ${g^^}: boot-time probe as root (intruder_t): /dev/bpf and /dev/goose refused" \
       "$(c '[[ "$P" == *"/dev/bpf O_RDWR: refused"* ]] && [[ "$P" == *"/dev/goose O_WRONLY: refused"* ]]')"
    P=$(sed -n '/net_probe as uid 1102/,/boot done/p' "$con" | tr -d '\r')
    ok "guest ${g^^}: boot-time probe as the relay's uid: /dev/bpf refused, non-GOOSE frame refused" \
       "$(c '[[ "$P" == *"/dev/bpf O_RDWR: refused"* ]] && [[ "$P" == *"non-GOOSE frame to /dev/goose: refused"* ]]')"
done
if [ "$AUTH" = 1 ]; then
    HID=$(python3 -I -c 'import hmac,hashlib,sys; k=open(sys.argv[1],"rb").read()[:32]; print(hmac.new(k,b"goose_guard key id v1",hashlib.sha256).hexdigest()[:8])' "$GOOSE_KEY_FILE")
    IA=$(tr -d '\r' < "$CA" | sed -n 's/.*authentication on: HMAC-SHA256, 56-byte extension, key id \([0-9a-f]*\).*/\1/p' | tail -1)
    IB=$(tr -d '\r' < "$CB" | sed -n 's/.*authentication on: HMAC-SHA256, 56-byte extension, key id \([0-9a-f]*\).*/\1/p' | tail -1)
    ok "both consoles show the guard's line \"authentication on\" with the same key id as the host's copy of the key" \
       "$(c '[ -n "$IA" ] && [ "$IA" = "$IB" ] && [ "$IA" = "$HID" ]')" "guard A $IA, guard B $IB, host $HID"
    SA=$(tr -d '\r' < "$CA" | grep -c 'replay state file /data/demo/guard/replay.state not found; starting with an empty replay state' || true)
    SB=$(tr -d '\r' < "$CB" | grep -c 'replay state file /data/demo/guard/replay.state not found; starting with an empty replay state' || true)
    ok "both consoles show the guard's replay state file line (first boot: no file yet, empty state)" \
       "$(c '[ "$SA" -ge 1 ] && [ "$SB" -ge 1 ]')"
fi

for port in 2222 2223; do
    R=$(ssh -i "$SSH_KEY" -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
            -o ConnectTimeout=5 -o BatchMode=yes root@127.0.0.1 true 2>&1 || true)
    ok "ssh to the forwarded port $port gets no ssh server (connection closed or reset, no login prompt)" \
       "$(c '[[ "$R" != *"Permission denied"* ]] && { [[ "$R" == *"closed"* ]] || [[ "$R" == *"reset"* ]] || [[ "$R" == *"refused"* ]] || [[ "$R" == *"timed out"* ]]; }')" "$R"
done

for i in $(seq 1 30); do [ -n "$(pos)" ] && break; sleep 1; done
sleep 2
ok "breaker (B) answers MMS: closed, GOOSE supervision healthy" \
   "$(c '[ "$(pos)" = "on (closed)" ] && [ "$(brk read QNXBreakerB/LGOS1.St.stVal ST | val)" = true ]')"
ok "relay (A) answers MMS: not tripped" "$(c '[ "$(relay read QNXRelayA/PTOC1.Op.general ST | val)" = false ]')"
R=$(relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800)
ok "normal mode (as booted): test input refused" "$(c '[[ "$R" == *failed* ]] && [ "$(relay read QNXRelayA/PTOC1.Op.general ST | val)" = false ]')" "$R"
R=$(env -u MMS_PASSWORD "$M" 127.0.0.1 10102 read QNXRelayA/PTOC1.Op.general ST 2>&1 || true)
ok "MMS without the password refused" "$(c '[[ "$R" == *"connect"*"failed"* ]]')" "$R"
R=$(relay operate QNXRelayA/LLN0.Mod 3)
ok "relay switched to test mode over MMS (LLN0.Mod = 3)" "$(c '[[ "$R" == *ok* ]]')" "$R"
R=$(relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800)
sleep 0.5
ok "fault in over MMS (800 A): relay tripped" "$(c '[ "$(relay read QNXRelayA/PTOC1.Op.general ST | val)" = true ]')" "$R"
ok "breaker opened on the GOOSE trip" "$(c '[ "$(pos)" = "off (open)" ]')"
relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 100 >/dev/null; sleep 0.5
brk operate QNXBreakerB/XCBR1.Pos true >/dev/null; sleep 0.3
ok "fault cleared, breaker closed over MMS" "$(c '[ "$(pos)" = "on (closed)" ]')"
if [ "$AUTH" = 1 ]; then
    R=$(python3 -I "$INJ" forge 100000 0 true 2>&1 || true)
    sleep 1
    ok "forged trip from the host (stNum 100000, no key) did not open the breaker" "$(c '[ "$(pos)" = "on (closed)" ]')" "$R"
    sleep 2
    ok "breaker supervision still healthy after the forgery (relay not locked out)" \
       "$(c '[ "$(brk read QNXBreakerB/LGOS1.St.stVal ST | val)" = true ]')"
    relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800 >/dev/null; sleep 0.5
    ok "a real trip afterwards still opens the breaker" "$(c '[ "$(pos)" = "off (open)" ]')"
    relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 100 >/dev/null; sleep 0.5
    brk operate QNXBreakerB/XCBR1.Pos true >/dev/null; sleep 0.3
    ok "fault cleared again, breaker closed over MMS" "$(c '[ "$(pos)" = "on (closed)" ]')"
fi
relay operate QNXRelayA/LLN0.Mod 1 >/dev/null
sleep 1

tr -d '\r' < "$CA" > "$EV/prod-console-a.txt"
tr -d '\r' < "$CB" > "$EV/prod-console-b.txt"
if [ "$AUTH" = 1 ]; then
    # Reboot of guest B with the same disk: its guard saved the replay state
    # (the trips above moved stNum) and must load it at the next boot. The
    # boot script prints the guard's "replay state" log lines on the console.
    # B is started again without the capture, so prod.pcap stays the first boot.
    prod b scripts/stop-qemu.sh >/dev/null
    prod b env GOOSE_NET="$GOOSE_NETSPEC" GOOSE_MAC=52:54:00:61:85:0b scripts/start-qemu.sh
    P=$(tr -d '\r' < "$CB")
    ok "guest B rebooted: console shows the guard loaded the saved replay state file" \
       "$(c '[[ "$P" == *"replay state file /data/demo/guard/replay.state: 1 APPID(s) loaded"* ]]')"
    ok "guest B rebooted: the guard log has no failed save of the replay state file" \
       "$(c '[[ "$P" != *"; not saved ("* ]]')"
    for i in $(seq 1 30); do [ -n "$(pos)" ] && break; sleep 1; done
    sleep 3
    ok "after the reboot the breaker accepts the relay's frames (closed, supervision healthy)" \
       "$(c '[ "$(pos)" = "on (closed)" ] && [ "$(brk read QNXBreakerB/LGOS1.St.stVal ST | val)" = true ]')"
    relay operate QNXRelayA/LLN0.Mod 3 >/dev/null
    relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800 >/dev/null; sleep 0.5
    ok "after the reboot a real trip still opens the breaker" "$(c '[ "$(pos)" = "off (open)" ]')"
    relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 100 >/dev/null; sleep 0.5
    brk operate QNXBreakerB/XCBR1.Pos true >/dev/null; sleep 0.3
    relay operate QNXRelayA/LLN0.Mod 1 >/dev/null
    tr -d '\r' < "$CB" > "$EV/prod-console-b-reboot.txt"
fi

prod b scripts/stop-qemu.sh >/dev/null
prod a scripts/stop-qemu.sh >/dev/null
tshark -r "$PCAP_B" -2 -R goose -w "$EV/prod.pcap" 2>/dev/null
scripts/notime.py pcap "$EV/prod.pcap" "$EV/prod.pcap"
TRIP=$(tshark -r "$EV/prod.pcap" -Y 'goose.stNum==2 && goose.sqNum==0' -T fields -e goose.boolean 2>/dev/null | head -1)
ok "capture on B's NIC has the trip message (stNum 2, sqNum 0, trip true)" "$(c '[[ "$TRIP" == True* ]]')" "first boolean: $TRIP"
if [ "$AUTH" = 1 ]; then
    NR=$(tshark -r "$EV/prod.pcap" -Y 'goose && eth.src == 52:54:00:61:85:0a' 2>/dev/null | wc -l)
    # PRP decoding off: its trailer heuristic can take the last bytes of a MAC value for a PRP trailer.
    NX=$(tshark --disable-protocol prp -r "$EV/prod.pcap" -Y 'goose && eth.src == 52:54:00:61:85:0a && goose.reserve1 == 0x0038' -T fields \
             -e vlan.trailer 2>/dev/null | awk 'length($1) == 112' | wc -l)
    ok "every relay frame in the capture carries the 56-byte extension (Reserved1 0x0038)" \
       "$(c '[ "$NR" -gt 0 ] && [ "$NX" = "$NR" ]')" "$NX of $NR"
    tshark -r "$EV/prod.pcap" -Y 'eth.src == 52:54:00:61:85:0a' -F pcap -w "$WORK/prod-relay.pcap" 2>/dev/null || true
    VER=$(python3 -I "$INJ" verify "$GOOSE_KEY_FILE" "$WORK/prod-relay.pcap")
    NV=$(grep -c 'accepted (MAC ok)' <<< "$VER" || true)
    ok "goose_inject.py verify with the host's copy of the key accepts every relay frame" "$(c '[ "$NV" = "$NR" ]')" "$NV of $NR accepted"
    find scripts/inject -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
fi
{
  echo "# evidence pcap = vtnet1 of guest B (production image), capture times replaced by frame numbers"
  echo
  scripts/decode-goose-pcap.sh "$EV/prod.pcap"
} > "$EV/prod-tshark.txt"
scripts/notime.py fix "$OUT" "$EV/prod-console-a.txt" "$EV/prod-console-b.txt" "$EV/prod-tshark.txt"
[ -f "$EV/prod-console-b-reboot.txt" ] && scripts/notime.py fix "$EV/prod-console-b-reboot.txt"

grep -E '^(PASS|FAIL)' "$OUT"
echo "$(grep -c '^PASS' "$OUT") pass, $FAILS fail -> $OUT"
[ "$FAILS" -eq 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
