#!/usr/bin/env bash
# Security test (part 4 of the relay stage) on the image built with
# --secpol=secure --policy=policy/secpol.txt (scripts/build-image.sh).
#   - goose_guard (uid 1101, goose_guard_t) is the only program that opens /dev/bpf
#   - relay (uid 1102, relay_t, started by slm) serves MMS on 102 and sends through /dev/goose
#   - breaker (uid 1103, breaker_t) receives through /dev/goose
# Negative tests with net_probe (tries /dev/bpf, /dev/goose, and a non-GOOSE write):
#   1. root process of type intruder_t           -> everything refused
#   2. process with the relay's uid and type      -> /dev/bpf refused; /dev/goose write
#                                                    allowed, but a non-GOOSE frame refused
#   3. process with the breaker's uid and type    -> /dev/bpf and /dev/goose write refused
#   4. the root ssh login (user_root_t)           -> recorded, not a pass criterion: it can
#                                                    open /dev/bpf (see policy/secpol.txt)
#   5. ssh with a password or keyboard-interactive login (no key) -> refused
#      (development image: key-only ssh; the production image has no sshd)
# Then a fault is injected over MMS: the trip must still reach the breaker.
# Writes evidence/secpol-test.txt. Exit 0 only if every check passes.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
source scripts/lib-guests.sh
EV=evidence
OUT="$EV/secpol-test.txt"
M="$WORK/build/apps-host/mmsctl"
FAILS=0
PCAP_A=""; PCAP_B=""

grep -q "^OPT_SECPOL='secure'" "$VM_DIR/output/options" || { echo "image not built with --secpol=secure; run scripts/build-image.sh"; exit 1; }
[ -x "$M" ] || scripts/build-apps.sh host >/dev/null
stage_apps relay breaker goose_guard net_probe
guests_up
install_apps a "$WORK/stage/apps/relay" "$WORK/stage/apps/goose_guard" "$WORK/stage/apps/net_probe" \
    "$QNX_TARGET/x86_64/usr/sbin/slm" scripts/guest/relay-slm.xml
install_apps b "$WORK/stage/apps/breaker" "$WORK/stage/apps/goose_guard" "$WORK/stage/apps/net_probe"
GA=$(start_guard a); GB=$(start_guard b)
gssh b "exec $RUN_BREAKER" > "$WORK/secpol-breaker.txt" 2>&1 &
BRK=$!
gssh a "$RUN_SLM /data/demo/relay-slm.xml < /dev/null > /data/demo/slm.out 2>&1 &"
sleep 3

# expect <description> <regex> <text>
expect() {
    if [[ "$3" =~ $2 ]]; then echo "PASS  $1" >> "$OUT"; else echo "FAIL  $1 (expected /$2/)" >> "$OUT"; FAILS=$((FAILS + 1)); fi
}
PS='pidin -F "%a %U %V %_ %N"'
{
  echo "# $(date -u +%F) security policy test, image built with mkqnximage --secpol=secure --policy=policy/secpol.txt"
  echo "## guest A: policy file in the boot image, no policy generator running"
  gssh a 'ls -l /proc/boot/secpol.bin; ls /dev/secpolgenerate 2>&1 | head -1'
  echo "## guest A: our processes (pid uid gid type name)"
  gssh a "$PS" | grep -E 'type|goose_guard|relay|slm'
  echo "## guest B: our processes"
  gssh b "$PS" | grep -E 'type|goose_guard|breaker'
  echo "## guard start lines"
  echo "A: $GA"; echo "B: $GB"
  echo "## /dev/bpf and /dev/goose on guest A (owner, mode and ACL come from mount_point rules in the policy)"
  gssh a 'ls -l /dev/bpf /dev/goose; getfacl /dev/bpf /dev/goose'
  echo
  echo "## Policy rules for our types (policy/secpol.txt)"
  sed -n '/=== Rules for type goose_guard_t/,/^$/p;/=== Rules for type intruder_t/,/^$/p;/=== Rules for type relay_t/,/^$/p;/=== Rules for type breaker_t/,/^$/p' policy/secpol.txt
  grep -E '^mount_point' policy/secpol.txt
  echo
} > "$OUT" 2>&1

{
  echo "## Probe 1: root (uid 0) process of type intruder_t on guest A"
  P1=$(gssh a 'on -T intruder_t /data/demo/net_probe; echo "exit $?"'); echo "$P1"
  echo "## Probe 2: process with the relay's uid 1102 and type relay_t on guest A"
  P2=$(gssh a 'on -T relay_t -u 1102:1100 /data/demo/net_probe; echo "exit $?"'); echo "$P2"
  echo "## Probe 3: process with the breaker's uid 1103 and type breaker_t on guest B"
  P3=$(gssh b 'on -T breaker_t -u 1103:1100 /data/demo/net_probe; echo "exit $?"'); echo "$P3"
  echo "## Probe 4 (recorded, not a pass criterion): the root ssh login, type user_root_t, on guest A"
  P4=$(gssh a '/data/demo/net_probe; echo "exit $?"'); echo "$P4"
  echo
} >> "$OUT" 2>&1
P1=$(sed -n '/## Probe 1/,/## Probe 2/p' "$OUT"); P2=$(sed -n '/## Probe 2/,/## Probe 3/p' "$OUT")
P3=$(sed -n '/## Probe 3/,/## Probe 4/p' "$OUT")
expect "intruder_t as root: /dev/bpf refused"            'open /dev/bpf O_RDWR: refused'   "$P1"
expect "intruder_t as root: /dev/goose refused"          'open /dev/goose O_WRONLY: refused' "$P1"
expect "relay uid/type: /dev/bpf refused"                'open /dev/bpf O_RDWR: refused'   "$P2"
expect "relay uid/type: /dev/goose open for write"       'open /dev/goose O_WRONLY: ALLOWED' "$P2"
expect "relay uid/type: non-GOOSE frame refused by guard" 'write non-GOOSE frame to /dev/goose: refused' "$P2"
expect "breaker uid/type: /dev/bpf refused"              'open /dev/bpf O_RDWR: refused'   "$P3"
expect "breaker uid/type: /dev/goose write refused"      'open /dev/goose O_WRONLY: refused' "$P3"

{
  echo
  echo "## Trip after the probes: fault injected over MMS (host -> relay on A, as uid 1102)"
  "$M" 127.0.0.1 10102 write QNXRelayA/GGIO1.SimA.setMag.f SP float 800
  sleep 0.5
  "$M" 127.0.0.1 10102 read QNXRelayA/PTOC1.Op.general ST
  "$M" 127.0.0.1 10103 read QNXBreakerB/XCBR1.Pos.stVal ST
} >> "$OUT" 2>&1
TRIP=$(tail -3 "$OUT")
expect "relay trips (MMS on port 102 served by non-root relay)" 'PTOC1.Op.general \[ST\] = true' "$TRIP"
expect "breaker opened by the GOOSE trip through both guards"   'off \(open\)' "$TRIP"

gssh b 'slay -s INT breaker' >/dev/null || true   # slay exits with the number of processes signalled
wait "$BRK" 2>/dev/null || true
{
  echo
  echo "## slog2 of the guard on guest A (refused writes are logged with the client pid)"
  gssh a 'slog2info -b goose_guard'
  echo "## relay start line (guest A)"
  gssh a 'slog2info -b relay' | grep 'starting pid' | head -1
  echo "## breaker output (guest B)"
  cat "$WORK/secpol-breaker.txt"
} >> "$OUT" 2>&1
for port in 2222 2223; do
    R=$(ssh -p "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
            -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive \
            -o BatchMode=yes -o IdentitiesOnly=yes root@127.0.0.1 true 2>&1 || true)
    { echo; echo "## ssh to port $port with password or keyboard-interactive only"; echo "$R"; } >> "$OUT"
    expect "ssh port $port: password and keyboard-interactive login refused (server offers publickey only)" \
           'Permission denied \(publickey\)' "$R"
done
gssh a 'slay slm' >/dev/null 2>&1 || true
guests_down
scripts/notime.py fix "$OUT"

echo "$(grep -c '^PASS' "$OUT") pass, $FAILS fail -> $OUT"
[ "$FAILS" -eq 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
