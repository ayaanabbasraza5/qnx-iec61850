#!/usr/bin/env bash
# Optional GOOSE authentication test (docs/GOOSE_AUTH.md, section 6.4),
# development image, both guests. The same attacks are run with
# authentication OFF (guards without -k, as on main) and ON (goose_guard -k).
# Part 3 reboots guest B, then both guests, to show the replay state file
# (-s): an old signed trip replayed before any relay frame is dropped, and
# the relay is accepted afterwards (also after its own restart).
#
# SCOPE: injected frames go only into OUR OWN QEMU socket network
# (scripts/inject/goose_inject.py; 127.0.0.1 multicast, TTL 0).
#
# The key: 32 random bytes in $GOOSE_KEY_FILE (default
# $WORK/goose-auth/goose.key, made if missing, never in the repository). A
# second key for the wrong-key case is made in $WORK/goose-auth/wrong.key.
# No key bytes and no MAC values are printed.
#
# Writes evidence/auth-test.txt (pass/fail), evidence/auth-test-logs.txt (guard
# and breaker logs), evidence/auth-test.pcap (relay frames on B's NIC with
# authentication on), evidence/auth-test-tshark.txt. No measured times.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
export GOOSE_AUTH=1                 # install_apps installs the key; guards get -k only where this test says
source scripts/lib-guests.sh
EV=evidence
OUT="$EV/auth-test.txt"
LOGS="$EV/auth-test-logs.txt"
M="$WORK/build/apps-host/mmsctl"
INJ=scripts/inject/goose_inject.py
KEY="$GOOSE_KEY_FILE"
WRONG="$WORK/goose-auth/wrong.key"
PCAP_A=""
PCAP_B="$WORK/auth-test-b.pcap"
RELAY_MAC=52:54:00:61:85:0a
FAILS=0
[ -x "$M" ] || scripts/build-apps.sh host >/dev/null
( umask 077; head -c 32 /dev/urandom > "$WRONG" )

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
note() { printf '\n## %s\n' "$1" >> "$OUT"; }
inj()  { python3 -I "$INJ" "$@" >> "$WORK/auth-test-inject.txt" 2>&1; }
guard_stop()  { gssh "$1" 'slay -s KILL goose_guard' >/dev/null 2>&1 || true; sleep 0.5; }
guard_start() {   # guard_start a|b on|off [more options]
    local g=$1 mode=$2; shift 2
    local opts="$*"
    [ "$g" = a ] && opts="$GUARD_A_RULES $opts"
    [ "$mode" = on ] && opts="$AUTH_ARGS $opts"
    gssh "$g" "on -T goose_guard_t -u 1101:1100 /data/demo/goose_guard -i vtnet1 $opts < /dev/null >> /data/demo/guard.log 2>&1 &
               waitfor /dev/goose 5"
}
stats() { gssh "$1" "on -T breaker_t -u 1103:1100 /data/demo/net_probe -s" 2>&1 || true; }
snap()  { S=$(stats b); }
v()     { echo "$S" | grep -o "\b$1=[0-9]*" | head -1 | cut -d= -f2; }
trip_cycle() {   # trip_cycle <label>: fault -> breaker opens; clear -> close over MMS
    relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 800 >/dev/null; sleep 0.5
    local p; p=$(pos)
    ok "$1: fault (800 A) -> breaker opened" "$(c '[ "$p" = "off (open)" ]')"
    relay write QNXRelayA/GGIO1.SimA.setMag.f SP float 100 >/dev/null; sleep 0.5
    brk operate QNXBreakerB/XCBR1.Pos true >/dev/null; sleep 0.3
    p=$(pos)
    ok "$1: fault cleared, breaker closed over MMS" "$(c '[ "$p" = "on (closed)" ]')"
}
# After a forged frame with higher counters was accepted, guard B and the
# breaker keep refusing the real relay until it sends a newer state. A relay
# restart is accepted only if its header time t is newer than the forged one,
# and the forged t comes from the host clock, which the guest clock may lag.
# So the test recovers by restarting guard B (shared memory and state file
# removed) and the breaker: the recovery step in docs/GOOSE_AUTH.md section 8.
reset_b() {   # reset_b on|off
    gssh b 'slay -s INT breaker' >/dev/null 2>&1 || true
    wait "$BRK" 2>/dev/null || true
    guard_stop b
    gssh b 'rm -f /dev/shmem/goose_guard.replay /data/demo/guard/replay.state'
    guard_start b "$1"
    gssh b "exec $RUN_BREAKER" >> "$WORK/auth-test-breaker.txt" 2>&1 &
    BRK=$!
    sleep 3
}
STATE=/data/demo/guard/replay.state
# reboot_guest a|b: shut the guest down and start the same disk again (no copy
# from A to B, no capture), then bring up the GOOSE NIC.
reboot_guest() {
    local g=$1 mac=52:54:00:61:85:0a
    [ "$g" = b ] && mac=52:54:00:61:85:0b
    ( unset SSH_PORT MMS_PORT STATE_DIR; GUEST=$g scripts/stop-qemu.sh >/dev/null 2>&1 || true )
    ( unset SSH_PORT MMS_PORT STATE_DIR; GUEST=$g GOOSE_NET="$GOOSE_NETSPEC" GOOSE_MAC=$mac scripts/start-qemu.sh >/dev/null )
    gssh "$g" "hostname qnx-$g; ifconfig vtnet1 up"
}
glog_b() { gssh b 'cat /data/demo/guard.log' | tr -d '\r'; }
records() { { tshark -r "$1" 2>/dev/null || true; } | wc -l; }   # complete records in a (possibly live) capture
keyid() { python3 -I -c 'import hmac,hashlib,sys; k=open(sys.argv[1],"rb").read()[:32]; print(hmac.new(k,b"goose_guard key id v1",hashlib.sha256).hexdigest()[:8])' "$1"; }

stage_apps relay breaker goose_guard net_probe goose_top
rm -f "$WORK/auth-test-"*.txt
guests_up >/dev/null
install_apps a "$WORK/stage/apps/relay" "$WORK/stage/apps/goose_guard" "$WORK/stage/apps/net_probe" >/dev/null
install_apps b "$WORK/stage/apps/breaker" "$WORK/stage/apps/goose_guard" "$WORK/stage/apps/net_probe" \
    "$WORK/stage/apps/goose_top" >/dev/null
gssh a 'rm -f /data/demo/guard.log /dev/shmem/goose_guard.replay /data/demo/guard/replay.state'
gssh b 'rm -f /data/demo/guard.log /dev/shmem/goose_guard.replay /data/demo/guard/replay.state'

{
  echo "# $(date -u +%F) optional GOOSE authentication (goose_guard -k), development image, two guests"
  echo "# Frames are injected into our own QEMU socket network only (scripts/inject/goose_inject.py)."
  echo "# Authentication options when on: $AUTH_ARGS; guard A also: $GUARD_A_RULES"
  echo "# Follows the idea of the IEC 62351-6 extension; not compliant (docs/GOOSE_AUTH.md section 7)."
} > "$OUT"

# ---------------------------------------------------------------------------
note "Part 1: authentication OFF (guards without -k, as on main)"
guard_start a off; guard_start b off
gssh b "exec $RUN_BREAKER" > "$WORK/auth-test-breaker.txt" 2>&1 &
BRK=$!
sleep 1
gssh a "exec $RUN_RELAY" > "$WORK/auth-test-relay.txt" 2>&1 &
REL=$!
sleep 3
ok "off: breaker closed, supervision healthy" "$(c '[ "$(pos)" = "on (closed)" ] && [ "$(st)" = true ]')"
L=$(gssh a 'cat /data/demo/guard.log'; gssh b 'cat /data/demo/guard.log')
ok "off: neither guard logs an authentication line" "$(c '! grep -q "authentication" <<< "$L"')"
snap
ok "off: DCMD_GOOSE_GET_AUTH reports off (net_probe -s prints no authentication line)" \
   "$(c '! grep -q "authentication on" <<< "$S"')" "$(grep -m1 'goose_guard stats' <<< "$S")"
CL=$(gssh b "pidin -p $(gpid b goose_guard) rlimits" | grep 'Core dump' | tr -s ' ')
ok "off: guard B core file limit unchanged (as on main)" "$(c '[[ "$CL" == *"infinity : infinity"* ]]')" "$CL"
trip_cycle "off: real trip"
R=$(python3 -I "$INJ" forge 100000 0 true 2>&1 || true)
sleep 0.5
P=$(pos)
ok "off, DOCUMENTED GAP: a forged trip with higher counters (stNum 100000) and no key OPENED the breaker" \
   "$(c '[ "$P" = "off (open)" ]')" "$R; position: $P"
reset_b off
ok "off: recovery: guard B and breaker restarted (replay state cleared), breaker closed, supervision healthy" \
   "$(c '[ "$(pos)" = "on (closed)" ] && [ "$(st)" = true ]')"
# ---------------------------------------------------------------------------
guard_stop a; guard_stop b
sleep 0.5
cp "$PCAP_B" "$WORK/auth-test-off.pcap"      # frames up to here: authentication off
N1=$(records "$WORK/auth-test-off.pcap")
W=$(tshark -r "$WORK/auth-test-off.pcap" -Y "goose && eth.src == $RELAY_MAC" -T fields -e goose.reserve1 -e goose.reserve2 \
        -e vlan.trailer 2>/dev/null | sort | uniq -c)
ok "off: on the wire every relay frame has Reserved1 0, Reserved2 0 and no trailer (as on main)" \
   "$(c '[ -n "$W" ] && [ "$(wc -l <<< "$W")" = 1 ] && [[ "$(echo $W)" =~ ^[0-9]+\ 0x0000\ 0x0000$ ]]')" "$(echo $W)"

note "Part 2: authentication ON (both guards with -k)"
guard_start a on; guard_start b on
sleep 3
HID=$(keyid "$KEY")
IDA=$(gssh a 'cat /data/demo/guard.log' | sed -n 's/.*authentication on: HMAC-SHA256, 56-byte extension, key id \([0-9a-f]*\).*/\1/p' | tail -1)
IDB=$(gssh b 'cat /data/demo/guard.log' | sed -n 's/.*authentication on: HMAC-SHA256, 56-byte extension, key id \([0-9a-f]*\).*/\1/p' | tail -1)
ok "on: both guards log \"authentication on\" with the same key id as the host's copy of the key" \
   "$(c '[ -n "$IDA" ] && [ "$IDA" = "$IDB" ] && [ "$IDA" = "$HID" ]')" "guard A $IDA, guard B $IDB, host $HID"
ok "on: breaker closed, supervision healthy (relay frames now signed)" "$(c '[ "$(pos)" = "on (closed)" ] && [ "$(st)" = true ]')"
L=$(glog_b | grep "replay state file" | tail -1)
snap
ok "on: no state file yet: guard B logs one info line and starts with an empty replay state (stateFile=2, missing)" \
   "$(c '[[ "$L" == *"$STATE not found; starting with an empty replay state"* ]] && [ "$(v stateFile)" = 2 ]')" "$L"

CL=$(gssh b "pidin -p $(gpid b goose_guard) rlimits" | grep 'Core dump' | tr -s ' ')
ok "on: guard B runs with core file limit 0 (RLIMIT_CORE, so a core file cannot hold the key)" \
   "$(c '[[ "$CL" == *" 0 : 0"* ]]')" "$CL"

K=$(gssh b 'ls -ln /data/demo/goose.key')
ok "key file on B: owner uid 1101, group 0, mode 400 (-r--------), 32 bytes" \
   "$(c '[[ "$K" =~ ^-r--------\ +1\ +1101\ +0\ +32\  ]]')" "$K"
R1=$(gssh b 'on -T relay_t -u 1102:1100 cat /data/demo/goose.key > /dev/null; echo rc=$?' 2>&1 || true)
R2=$(gssh b 'on -T breaker_t -u 1103:1100 cat /data/demo/goose.key > /dev/null; echo rc=$?' 2>&1 || true)
ok "key file: reading it as the relay's uid/type and as the breaker's uid/type is refused" \
   "$(c '[[ "$R1" == *"Permission denied"* ]] && [[ "$R2" == *"Permission denied"* ]] && [[ "$R1" != *"rc=0"* ]] && [[ "$R2" != *"rc=0"* ]]')" "$(echo $R1 | tr -d '\r') | $(echo $R2 | tr -d '\r')"

# Bad key files: the guard must refuse to start (exit 6) with one log line.
gssh b 'mkdir -p /data/demo/badkeys; cd /data/demo/badkeys; rm -f *
        head -c 31 /data/demo/goose.key > short.key
        cp /data/demo/goose.key group.key; chmod 440 group.key
        cp /data/demo/goose.key root.key; chmod 400 root.key
        ln -s /data/demo/goose.key link.key
        cp /data/demo/goose.key other.key; cp /data/demo/goose.key otherread.key
        chown 1101:0 short.key group.key; chmod 400 short.key
        chown 1103:0 other.key otherread.key; chmod 400 other.key; chmod 444 otherread.key
        chown 0:0 root.key; chmod 755 /data/demo/badkeys'
# root: owned by root, mode 400 (open refused). other: owned by the breaker's
# uid 1103, mode 400 (open refused). otherread: owned by uid 1103, mode 444,
# so open works and the owner check in the guard refuses it.
for k in short group root other otherread link missing; do
    R=$(gssh b "on -T goose_guard_t -u 1101:1100 /data/demo/goose_guard -i vtnet1 -d /dev/goose-badkey \
                -k /data/demo/badkeys/$k.key < /dev/null 2>&1; echo rc=\$?; ls /dev/goose-badkey 2>&1 | head -1" 2>&1 || true)
    E=$(grep -o 'authentication key .*not starting' <<< "$R" || true)
    ok "bad key file ($k): guard refuses to start, exit code 6, /dev/goose-badkey absent, one log line" \
       "$(c '[[ "$R" == *"rc=6"* ]] && [[ "$R" == *"No such file"* ]] && [ "$(grep -c "not starting" <<< "$R")" = 1 ]')" "$E"
    [ "$k" = otherread ] && ok "bad key file (otherread): refused by the owner check (\"not owned by the guard's uid\")" \
        "$(c '[[ "$E" == *"not owned by the guard'"'"'s uid"* ]]')"
done
gssh b 'rm -rf /data/demo/badkeys'
# Option values out of range: refused before the key is read.
for a in "-q 0" "-q 100001" "-q abc" "-A 0x13001:01:0c:cd:01:00:30" "-A 0x3001:01:0c:cd:01:00:300" \
         "-A 0x3001:02:0c:cd:01:00:30" "-A 0x3001:01:0c:cd:01:00:30x"; do
    R=$(gssh b "on -T goose_guard_t -u 1101:1100 /data/demo/goose_guard -i vtnet1 -d /dev/goose-badkey \
                -k /data/demo/goose.key $a < /dev/null 2>&1; echo rc=\$?; ls /dev/goose-badkey 2>&1 | head -1" 2>&1 || true)
    ok "bad option value ($a): guard refuses to start, exit code 1, /dev/goose-badkey absent" \
       "$(c '[[ "$R" == *"rc=1"* ]] && [[ "$R" == *"No such file"* ]] && grep -q "^bad -[qA]" <<< "$R"')" "$(grep -m1 '^bad' <<< "$R")"
done

snap; RX0=$(v rxAuthOk)
trip_cycle "on: real trip"
snap
ok "on: guard B counted authenticated frames (rxAuthOk grew), none without or with a bad extension or MAC" \
   "$(c '[ "$(v rxAuthOk)" -gt "$RX0" ] && [ "$(v rxNoExt)" = 0 ] && [ "$(v rxBadExt)" = 0 ] && [ "$(v rxBadMac)" = 0 ]')" \
   "$(grep 'authentication on' <<< "$S")"
SA=$(stats a)
ok "on: guard A signed every frame it sent (txSigned = txFrames > 0)" \
   "$(c '[[ "$SA" =~ txFrames=([0-9]+) ]] && T=${BASH_REMATCH[1]} && [[ "$SA" =~ txSigned=([0-9]+) ]] && [ "${BASH_REMATCH[1]}" = "$T" ] && [ "$T" -gt 0 ]')" \
   "$(grep 'authentication on' <<< "$SA")"
# The state file: written by the guard's writer thread after state changes.
F=$(gssh b "ls -ln $STATE; ls -lnd /data/demo/guard" 2>&1 | tr -d '\r' | awk '{print $1, $3, $4, $5, $NF}')
snap
ok "on: state file written after the state changes (stateSaves > 0): owner uid 1101, mode 600, 620 bytes; directory owner 1101, mode 700" \
   "$(c '[ "$(v stateSaves)" -gt 0 ] && [ "$(v stateSaveErrors)" = 0 ] && grep -q "^-rw------- 1101 [0-9]* 620 $STATE$" <<< "$F" && grep -q "^drwx------ 1101 0 [0-9]* /data/demo/guard$" <<< "$F"')" \
   "$(echo "$F" | tr '\n' ';') stateSaves=$(v stateSaves)"
for who in "relay_t -u 1102:1100" "breaker_t -u 1103:1100"; do
    R=$(gssh b "on -T $who cat $STATE > /dev/null; echo read rc=\$?
                on -T $who sh -c 'echo x >> $STATE'; echo write rc=\$?
                on -T $who rm $STATE; echo unlink rc=\$?
                on -T $who touch /data/demo/guard/other; echo create rc=\$?
                ls -ln $STATE | awk '{print \$1, \$3, \$5}'" 2>&1 | tr -d '\r')
    ok "on: state file as ${who%% *} (uid ${who##*-u }): read, write, unlink and creating a file in its directory refused, file unchanged" \
       "$(c '! grep -q " rc=0" <<< "$R" && [ "$(grep -c " rc=" <<< "$R")" = 4 ] && [ "$(tail -1 <<< "$R")" = "-rw------- 1101 620" ]')" \
       "$(grep -o '[a-z]* rc=[0-9]*' <<< "$R" | tr '\n' ' ')"
done

cp "$PCAP_B" "$WORK/auth-test-on1.pcap"
N2=$(records "$WORK/auth-test-on1.pcap")
tshark -r "$WORK/auth-test-on1.pcap" -Y "frame.number > $N1" -F pcap -w "$WORK/auth-test-onpart.pcap" 2>/dev/null || true
# stNum of the signed trip frame just captured (first state change with authentication on)
TS=$(tshark -r "$WORK/auth-test-onpart.pcap" -Y "goose.sqNum == 0 && eth.src == $RELAY_MAC" -T fields -e goose.stNum 2>/dev/null | head -1)

# Forged and changed frames. Each must leave the breaker closed and the
# relay's state in guard B unchanged; each counter grows by one.
appid_st() { gssh b 'on -T breaker_t -u 1103:1100 /data/demo/goose_top -n 1' | awk '$1 == "0x3001" {print $2}'; }
attack() {   # attack <counter> <log text> <description> <inject args...>
    local cnt=$1 logtxt=$2 desc=$3; shift 3
    snap; local before; before=$(v "$cnt"); local stb; stb=$(appid_st)
    local lb; lb=$(gssh b "grep -c -- \"$logtxt\" /data/demo/guard.log" || true)
    inj "$@"
    sleep 0.5
    snap; local after; after=$(v "$cnt"); local p; p=$(pos); local sta; sta=$(appid_st)
    local la; la=$(gssh b "grep -c -- \"$logtxt\" /data/demo/guard.log" || true)
    ok "on: $desc: dropped by guard B ($cnt $before -> $after, one log line), breaker closed, APPID state unchanged" \
       "$(c '[ "$after" = $((before + 1)) ] && [ "$p" = "on (closed)" ] && [ "$la" = $((lb + 1)) ] && [ "$sta" = "$stb" ]')" \
       "$(gssh b "grep -- \"$logtxt\" /data/demo/guard.log | tail -1")"
}
attack rxNoExt  "stNum 200000 sqNum 0 from .*: no authentication extension" \
       "forged trip, fresh higher counters (stNum 200000), no key" forge 200000 0 true
sleep 3
ok "on: after the forgery the real relay is not locked out: supervision healthy" "$(c '[ "$(st)" = true ]')"
attack rxBadMac "stNum 200001 sqNum 0 from .*: MAC does not match" \
       "forged trip signed with a wrong key (stNum 200001)" --key "$WRONG" forge 200001 0 true
attack rxBadMac "stNum 200002 sqNum 0 from .*: MAC does not match" \
       "signed trip with the simulation bit of Reserved1 flipped, CRC recomputed (stNum 200002)" --key "$KEY" auth-simflip 200002 0
attack rxBadMac "stNum 200003 sqNum 0 from .*: MAC does not match" \
       "signed trip with one APDU byte changed (stNum 200003)" --key "$KEY" auth-tamper 200003 0
attack rxBadExt "stNum 200004 sqNum 0 from .*: authentication extension malformed" \
       "signed trip with the CRC in Reserved2 changed (stNum 200004)" --key "$KEY" auth-badcrc 200004 0
attack rxBadExt "stNum 200005 sqNum 0 from .*: authentication extension malformed" \
       "signed trip with the last 8 bytes cut off (stNum 200005)" --key "$KEY" auth-short 200005 0
attack rxNoExt  "stNum $TS sqNum 0 from .*: no authentication extension" \
       "captured signed trip with the extension removed (stNum $TS)" auth-strip "$WORK/auth-test-onpart.pcap" "$TS" 0
trip_cycle "on: real trip after the changed frames"

# Replay of a captured signed frame: the MAC is valid, the replay check drops it.
snap; OK0=$(v rxAuthOk); RP0=$(v rxReplayDropped)
inj replay "$WORK/auth-test-onpart.pcap" "$TS" 0
sleep 0.5
snap
ok "on: captured signed trip (stNum $TS) replayed: MAC ok (rxAuthOk +1), then dropped as a replay (rxReplayDropped +1), breaker closed" \
   "$(c '[ "$(v rxAuthOk)" -gt "$OK0" ] && [ "$(v rxReplayDropped)" = $((RP0 + 1)) ] && [ "$(pos)" = "on (closed)" ]')"

# Guard B restart: the replay state is kept in shared memory.
guard_stop b
guard_start b on
sleep 2
KEPT=$(gssh b 'cat /data/demo/guard.log' | grep 'replay state in shared memory' | tail -1)
L=$(glog_b | grep "replay state file" | tail -1)
snap; RP0=$(v rxReplayDropped)
inj replay "$WORK/auth-test-onpart.pcap" "$TS" 0
sleep 0.5
snap
ok "on: guard B killed (SIGKILL) and restarted: replay state kept; the same signed old trip right after the restart is dropped by the guard" \
   "$(c '[[ "$KEPT" == *"1 APPID(s) kept"* ]] && [ "$(v rxReplayDropped)" = $((RP0 + 1)) ] && [ "$(pos)" = "on (closed)" ] && [ "$(v replayStore)" = 1 ]')" "$KEPT"
ok "on: after the guard restart the state file is not read (shared memory kept the state; stateFile=4)" \
   "$(c '[[ "$L" == *"not read: the shared memory kept the previous guard"* ]] && [ "$(v stateFile)" = 4 ]')" "$L"

# The shared memory object: only the guard's uid may read, write or remove it.
SHM=$(gssh b 'ls -ln /dev/shmem/goose_guard.replay' 2>&1 | tr -d '\r')
ok "on: shared memory /dev/shmem/goose_guard.replay: owner uid 1101, mode 600" \
   "$(c '[[ "$SHM" =~ ^nrw-------\ +[0-9]+\ +1101\  ]]')" "$SHM"
for who in "relay_t -u 1102:1100" "breaker_t -u 1103:1100"; do
    R=$(gssh b "on -T $who cat /dev/shmem/goose_guard.replay > /dev/null; echo read rc=\$?
                on -T $who sh -c 'echo x >> /dev/shmem/goose_guard.replay'; echo write rc=\$?
                on -T $who rm /dev/shmem/goose_guard.replay; echo unlink rc=\$?
                ls -ln /dev/shmem/goose_guard.replay" 2>&1 | tr -d '\r')
    ok "on: shared memory as ${who%% *} (uid ${who##*-u }): read, write and unlink refused, object unchanged" \
       "$(c '[ "$(grep -c "Permission denied" <<< "$R")" = 3 ] && ! grep -q " rc=0" <<< "$R" && [ "$(tail -1 <<< "$R")" = "$SHM" ]')" \
       "$(grep -o '[a-z]* rc=[0-9]*' <<< "$R" | tr '\n' ' ')"
done

# Relay restart (as slm does after a crash): the relay starts again at
# stNum 1 with a newer t. The captured signed trip has a higher stNum but an
# older t; with authentication the guard must drop it (review of 7bc1ca9).
gssh a 'slay -s KILL relay' >/dev/null 2>&1 || true
wait "$REL" 2>/dev/null || true
sleep 1
gssh a "exec $RUN_RELAY" >> "$WORK/auth-test-relay.txt" 2>&1 &
REL=$!
sleep 4
ST1=$(appid_st)
ok "on: relay killed and restarted: guard B took its new state (stNum 1), breaker closed, supervision healthy" \
   "$(c '[ "$ST1" = 1 ] && [ "$(pos)" = "on (closed)" ] && [ "$(st)" = true ]')" "guard B APPID 0x3001 stNum $ST1"
snap; OK0=$(v rxAuthOk); RP0=$(v rxReplayDropped)
inj replay "$WORK/auth-test-onpart.pcap" "$TS" 0
sleep 0.5
snap; STR=$(appid_st)
ok "on: captured signed trip (stNum $TS, older t) replayed after the relay restart: MAC ok, dropped by the replay check (rxReplayDropped +1), APPID state unchanged, breaker closed" \
   "$(c '[ "$(v rxAuthOk)" -gt "$OK0" ] && [ "$(v rxReplayDropped)" = $((RP0 + 1)) ] && [ "$STR" = "$ST1" ] && [ "$(pos)" = "on (closed)" ]')" \
   "$(gssh b 'grep -- "stNum '"$TS"' sqNum 0 from" /data/demo/guard.log | tail -1')"
trip_cycle "on: real trip after the relay restart"

# A damaged state file (one byte changed; then owned by root): read at start-up
# only when the shared memory is new, so remove that first, as after a reboot.
# Expected: one warning, an empty state, stateFile=3, and the relay's next
# frame accepted (the guard then writes a good file again).
damaged() {   # damaged <description> <log text> <command on B>
    guard_stop b
    gssh b "rm -f /dev/shmem/goose_guard.replay; $3"
    guard_start b on
    sleep 3
    snap
    local l n
    l=$(glog_b | grep "replay state file" | tail -1)
    n=$(glog_b | grep -c "replay state file $STATE: $2" || true)
    ok "on: state file $1: one warning, empty state (stateFile=3), relay accepted, supervision healthy, file written again" \
       "$(c '[ "$n" = 1 ] && [[ "$l" == *"starting with an empty replay state"* ]] && [ "$(v stateFile)" = 3 ] && [ "$(v stateLoaded)" = 0 ] && [ "$(st)" = true ] && [ "$(v stateSaves)" -ge 1 ]')" "$l"
}
damaged "with one byte changed" "MAC does not match" \
    "printf X | dd of=$STATE bs=1 seek=13 conv=notrunc 2>/dev/null"
damaged "owned by root, mode 600 (the guard cannot open it)" "cannot open" "chown 0:0 $STATE"
damaged "owned by root, mode 644" "not owned by the guard's uid" "chown 0:0 $STATE; chmod 644 $STATE"
damaged "readable by others (mode 604)" "group or others have permissions on it" "chmod 604 $STATE"
F=$(gssh b "ls -ln $STATE" | tr -d '\r' | awk '{print $1, $3, $5}')
ok "on: after the damaged files the guard wrote a good state file again (owner 1101, mode 600)" \
   "$(c '[ "$F" = "-rw------- 1101 620" ]')" "$F"

# Floods. Unsigned frames for a foreign APPID stop at the allowlist (no HMAC);
# frames with a well-formed extension and a wrong MAC for the relay's APPID
# are limited by the receive rate limit before the HMAC.
snap; D0=$(v rxDenied); BM0=$(v rxBadMac)
BPID=$(gpid b breaker)
inj flood 2000
sleep 1
snap
ok "on: 2000 unsigned frames for foreign APPID 0x3999: stopped by the receive allowlist, no MAC computed (rxBadMac unchanged)" \
   "$(c '[ "$(v rxDenied)" -gt "$D0" ] && [ "$(v rxBadMac)" = "$BM0" ]')" "rxDenied $D0 -> $(v rxDenied)"
T=$(gssh b 'on -T breaker_t -u 1103:1100 /data/demo/goose_top -n 1')
ok "on: goose_top lists only APPID 0x3001 (foreign APPIDs never reach the APPID table)" \
   "$(c '[ "$(awk "/^0x/" <<< "$T" | wc -l)" = 1 ] && grep -q "^0x3001" <<< "$T"')"
# The QEMU socket network delivers only part of a burst to the guest, so for
# this case guard B runs with a lower receive rate limit (-q 20 frames/s).
guard_stop b; guard_start b on -q 20; sleep 2
GPID=$(gpid b goose_guard)
snap; BM1=$(v rxBadMac); RL0=$(v rxRateLimited)
inj --key "$WRONG" burst 1000
sleep 1
snap
RL=$(( $(v rxRateLimited) - RL0 )); BM=$(( $(v rxBadMac) - BM1 ))
ok "on (-q 20): 1000 trip frames with a well-formed extension and a wrong MAC sent at once: the receive rate limit dropped some before the MAC check" \
   "$(c '[ "$RL" -gt 0 ] && [ $((RL + BM)) -le 1000 ]')" "rate-limited (no MAC computed) $RL, MAC computed and wrong $BM"
sleep 3
ok "on: after the floods guard B and the breaker run (same pids), breaker closed, supervision healthy" \
   "$(c '[ "$(gpid b breaker)" = "$BPID" ] && [ "$(gpid b goose_guard)" = "$GPID" ] && [ "$(pos)" = "on (closed)" ] && [ "$(st)" = true ]')"
guard_stop b; guard_start b on; sleep 2

# Stated limit: whoever holds the key can forge.
R=$(python3 -I "$INJ" --key "$KEY" forge 300000 0 true 2>&1 || true)
sleep 0.5
ok "on, EXPECTED LIMIT: a forged trip signed with the right key and higher counters (stNum 300000) opens the breaker (anyone with the key can forge)" \
   "$(c '[ "$(pos)" = "off (open)" ]')" "$R"
reset_b on
ok "on: recovery: guard B (shared-memory state removed) and breaker restarted, breaker closed, supervision healthy" \
   "$(c '[ "$(pos)" = "on (closed)" ] && [ "$(st)" = true ]')"

# Mixed modes.
cp "$PCAP_B" "$WORK/auth-test-on2.pcap"
N3=$(records "$WORK/auth-test-on2.pcap")
guard_stop b; guard_start b off; sleep 2
trip_cycle "publisher signs, subscriber guard B without -k: the trip still works (the extension is ignored)"
guard_stop b; guard_start b on; sleep 2
ok "guard B back with -k: supervision healthy" "$(c '[ "$(st)" = true ]')"
guard_stop a; guard_start a off
snap; NE0=$(v rxNoExt)
sleep 3
snap
ok "publisher guard A without -k, subscriber guard B with -k: frames dropped (rxNoExt grew), breaker raised the lost-GOOSE alarm (fail closed)" \
   "$(c '[ "$(v rxNoExt)" -gt "$NE0" ] && [ "$(st)" = false ]')" "rxNoExt $NE0 -> $(v rxNoExt)"
guard_stop a; guard_start a on; sleep 3
ok "guard A back with -k: alarm cleared" "$(c '[ "$(st)" = true ]')"
trip_cycle "on: real trip at the end"

T=$(gssh b 'on -T breaker_t -u 1103:1100 /data/demo/goose_top -n 1')
ok "goose_top on B shows the authentication line" "$(c 'grep -q "^authentication on (key id $HID)" <<< "$T"')"
snap
ok "net_probe -s on B shows the authentication counters" "$(c 'grep -q "goose_guard authentication on (key id $HID)" <<< "$S"')"
{ echo; echo "## goose_top on B (one screen)"; echo "$T"; echo; echo "## net_probe -s on B"; echo "$S"; } >> "$OUT"

# ---------------------------------------------------------------------------
note "Part 3: replay state over a reboot (authentication on, state file -s)"
# Guest B rebooted while the relay keeps running. Guard A is stopped first, so
# no relay frame reaches guard B before the old trip is replayed: without the
# state file the first frame per APPID after a reboot is accepted whatever it is.
STB=$(appid_st)
gssh b 'slay -s INT breaker' >/dev/null 2>&1 || true
wait "$BRK" 2>/dev/null || true
guard_stop a
reboot_guest b
guard_start b on
sleep 1
snap; L=$(glog_b | grep "replay state file" | tail -1)
ok "B rebooted: guard B loaded the state file (stateFile=1, 1 APPID): APPID 0x3001 at stNum $STB before any relay frame" \
   "$(c '[[ "$L" == *"1 APPID(s) loaded"* ]] && [ "$(v stateFile)" = 1 ] && [ "$(v stateLoaded)" = 1 ] && [ "$(appid_st)" = "$STB" ]')" "$L"
RP0=$(v rxReplayDropped)
inj replay "$WORK/auth-test-onpart.pcap" "$TS" 0
sleep 0.5
snap
ok "B rebooted: captured signed trip (stNum $TS) replayed before any relay frame: MAC ok, dropped by the replay check (rxReplayDropped +1), state unchanged" \
   "$(c '[ "$(v rxAuthOk)" -ge 1 ] && [ "$(v rxReplayDropped)" = $((RP0 + 1)) ] && [ "$(appid_st)" = "$STB" ]')"
gssh b "exec $RUN_BREAKER" >> "$WORK/auth-test-breaker.txt" 2>&1 &
BRK=$!
sleep 1
guard_start a on
sleep 4
ok "B rebooted, relay kept running: its frames (stNum $STB, higher sqNum) accepted, breaker closed, supervision healthy" \
   "$(c '[ "$(appid_st)" = "$STB" ] && [ "$(pos)" = "on (closed)" ] && [ "$(st)" = true ]')"
trip_cycle "B rebooted: real trip"

# Both guests rebooted: the relay starts again at stNum 1 with a newer t.
STB=$(appid_st)
gssh a 'slay -s INT relay' >/dev/null 2>&1 || true
gssh b 'slay -s INT breaker' >/dev/null 2>&1 || true
wait "$REL" "$BRK" 2>/dev/null || true
reboot_guest a
reboot_guest b
guard_start b on
sleep 1
snap; L=$(glog_b | grep "replay state file" | tail -1)
ok "both rebooted: guard B loaded the state file (APPID 0x3001 at stNum $STB)" \
   "$(c '[[ "$L" == *"1 APPID(s) loaded"* ]] && [ "$(v stateFile)" = 1 ] && [ "$(appid_st)" = "$STB" ]')" "$L"
RP0=$(v rxReplayDropped)
inj replay "$WORK/auth-test-onpart.pcap" "$TS" 0
sleep 0.5
snap
ok "both rebooted: captured signed trip (stNum $TS) replayed before the relay starts: dropped by guard B (rxReplayDropped +1)" \
   "$(c '[ "$(v rxReplayDropped)" = $((RP0 + 1)) ] && [ "$(appid_st)" = "$STB" ]')"
guard_start a on
gssh b "exec $RUN_BREAKER" >> "$WORK/auth-test-breaker.txt" 2>&1 &
BRK=$!
sleep 1
gssh a "exec $RUN_RELAY" >> "$WORK/auth-test-relay.txt" 2>&1 &
REL=$!
sleep 4
ok "both rebooted: the relay's restart (stNum 1, sqNum 0, newer t) accepted by guard B, breaker closed, supervision healthy" \
   "$(c '[ "$(appid_st)" = 1 ] && [ "$(pos)" = "on (closed)" ] && [ "$(st)" = true ]')" "guard B APPID 0x3001 stNum $(appid_st)"
trip_cycle "both rebooted: real trip"

# ---------------------------------------------------------------------------
gssh a 'slay -s INT relay' >/dev/null 2>&1 || true
gssh b 'slay -s INT breaker' >/dev/null 2>&1 || true
wait "$REL" "$BRK" 2>/dev/null || true
{
  echo "# goose_guard log, guest A"; gssh a 'cat /data/demo/guard.log'
  echo; echo "# goose_guard log, guest B"; gssh b 'cat /data/demo/guard.log'
  echo; echo "# breaker output (guest B)"; cat "$WORK/auth-test-breaker.txt"
  echo; echo "# relay output (guest A)"; cat "$WORK/auth-test-relay.txt"
  echo; echo "# injector output (host)"; cat "$WORK/auth-test-inject.txt"
} > "$LOGS" 2>&1
guests_down

# Wire check of the relay's frames with authentication on (between the start
# of part 2 and the mixed-mode cases): Python verify with the host's key, and
# tshark. The evidence pcap holds these frames only.
tshark -r "$PCAP_B" -Y "frame.number > $N1 && frame.number <= $N3 && goose && eth.src == $RELAY_MAC" \
    -w "$EV/auth-test.pcap" 2>/dev/null
scripts/notime.py pcap "$EV/auth-test.pcap" "$EV/auth-test.pcap"
NF=$(tshark -r "$EV/auth-test.pcap" -Y goose 2>/dev/null | wc -l)
# PRP decoding off: its trailer heuristic can take the random last bytes of a
# MAC value for a PRP trailer (seen once in 108 frames), and the 56 bytes are
# then not shown as vlan.trailer.
W=$(tshark --disable-protocol prp -r "$EV/auth-test.pcap" -Y goose -T fields -e goose.reserve1 -e vlan.trailer 2>/dev/null \
        | awk '{print $1, length($2) / 2}' | sort | uniq -c)
ok "on, wire: every relay frame ($NF) has Reserved1 0x0038 (extension length 56) and a 56-byte trailer" \
   "$(c '[ "$NF" -gt 0 ] && [ "$(wc -l <<< "$W")" = 1 ] && [[ "$W" =~ ^\ *$NF\ 0x0038\ 56$ ]]')" "$(echo $W)"
VER=$(python3 -I "$INJ" verify "$KEY" "$EV/auth-test.pcap")
ok "on, wire: goose_inject.py verify (Python, host's key) accepts every relay frame the C guard signed" \
   "$(c '[ "$(grep -c "accepted (MAC ok)" <<< "$VER")" = "$NF" ]')" "$(grep -c 'accepted (MAC ok)' <<< "$VER") of $NF accepted"
BAD=$(tshark -r "$EV/auth-test.pcap" -Y '_ws.malformed || _ws.expert' 2>/dev/null | wc -l)
ok "on, wire: tshark decodes every GOOSE PDU with no malformed mark and no expert message" "$(c '[ "$BAD" = 0 ]')" "frames marked: $BAD"
{
  echo "# evidence/auth-test.pcap: relay frames on B's NIC with authentication on; capture times replaced by frame numbers"
  echo "# How the extension appears: tshark has no decoder for it. Reserved 1 shows 0x0038 (56), Reserved 2 the CRC,"
  echo "# and the 56 bytes after the APDU are shown as a trailer of the 802.1Q layer (vlan.trailer)."
  echo "# The count below is made with tshark's PRP decoder off: its trailer heuristic can take the random last"
  echo "# bytes of a MAC value for a PRP trailer (seen once in 108 frames)."
  echo
  echo "## Reserved1, Reserved2, trailer length (bytes) per frame, counted"
  tshark --disable-protocol prp -r "$EV/auth-test.pcap" -Y goose -T fields -e goose.reserve1 -e goose.reserve2 -e vlan.trailer 2>/dev/null \
      | awk '{print $1, $2, length($3) / 2}' | sort | uniq -c
  echo
  echo "## goose_inject.py verify with the host's copy of the key"
  echo "$VER" | awk '{$2=""; print}' | sort | uniq -c
  echo
  scripts/decode-goose-pcap.sh "$EV/auth-test.pcap"
} > "$EV/auth-test-tshark.txt"
rm -f "$WRONG" "$WORK/auth-test-off.pcap" "$WORK/auth-test-on1.pcap" "$WORK/auth-test-on2.pcap" "$WORK/auth-test-onpart.pcap"
find scripts/inject -name __pycache__ -type d -exec rm -rf {} + 2>/dev/null || true
scripts/notime.py fix "$OUT" "$LOGS" "$EV/auth-test-tshark.txt"

grep -E '^(PASS|FAIL)' "$OUT"
echo "$(grep -c '^PASS' "$OUT") pass, $FAILS fail -> $OUT"
[ "$FAILS" -eq 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
