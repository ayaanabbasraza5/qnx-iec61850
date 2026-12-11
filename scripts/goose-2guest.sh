#!/usr/bin/env bash
# GOOSE between two QNX guests (no root needed).
#   guest A (publisher) and guest B (subscriber) each get a 2nd NIC (vtnet1) on a
#   QEMU socket network (UDP multicast on 127.0.0.1). The user-mode NIC (vtnet0)
#   stays for ssh. QEMU filter-dump records vtnet1 of both guests.
#   A runs goose_demo_pub (2 state changes), B runs goose_demo_sub.
# Writes evidence/goose-2guest-{setup,pub,sub}.txt, evidence/goose-2guest.pcap
#   (GOOSE frames as received by guest B) and evidence/goose-2guest-tshark.txt.
# Exit 0 only if B received every message A sent, with no sequence errors.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
EV=evidence
NETSPEC="mcast=230.0.0.1:12345,localaddr=127.0.0.1"
PCAP_A="$WORK/goose-2guest-a.pcap"
PCAP_B="$WORK/goose-2guest-b.pcap"
CHANGES=2
HEARTBEAT=1000

# Run ssh/scp against guest $1. Clear the per-guest settings first: env.sh keeps
# values that are already set, so a stale SSH_PORT would reach the wrong guest.
guest_env() { unset SSH_PORT MMS_PORT STATE_DIR; GUEST=$1; source scripts/env.sh >/dev/null; }
gssh() { local g=$1; shift; ( guest_env "$g"; ssh "${SSH_OPTS[@]}" root@127.0.0.1 "$@" ); }
gscp() { local g=$1; shift; ( guest_env "$g"; scp "${SCP_OPTS[@]}" "$@" ); }

[ -x "$WORK/build/apps-qnx/goose_demo_pub" ] || scripts/build-apps.sh qnx
mkdir -p "$WORK/stage/apps"
for b in goose_demo_pub goose_demo_sub; do
    ntox86_64-strip -o "$WORK/stage/apps/$b" "$WORK/build/apps-qnx/$b"
done

GUEST=b scripts/stop-qemu.sh >/dev/null 2>&1 || true
GUEST=a scripts/stop-qemu.sh >/dev/null 2>&1 || true
scripts/make-guest-b.sh
rm -f "$PCAP_A" "$PCAP_B"
GUEST=a GOOSE_NET="$NETSPEC" GOOSE_MAC=52:54:00:61:85:0a GOOSE_PCAP="$PCAP_A" scripts/start-qemu.sh
GUEST=b GOOSE_NET="$NETSPEC" GOOSE_MAC=52:54:00:61:85:0b GOOSE_PCAP="$PCAP_B" scripts/start-qemu.sh

{
  echo "# $(date -u +%FT%TZ) two QNX guests, GOOSE NIC vtnet1 on QEMU -netdev socket,$NETSPEC"
  for g in a b; do
    gssh $g "hostname qnx-$g; mkdir -p /data/demo; ifconfig vtnet1 up"
    gscp $g "$WORK/stage/apps/goose_demo_pub" "$WORK/stage/apps/goose_demo_sub" root@127.0.0.1:/data/demo/
    echo "## guest $g"
    gssh $g 'uname -a; hostname; pidin info | head -3; ifconfig vtnet1; ls -l /dev/bpf'
  done
} > "$EV/goose-2guest-setup.txt" 2>&1

# Subscriber in the foreground of a background ssh session; publisher on A.
# Publisher runs about 2 s + 4.3 s per change; start 3 s early, keep 6 s slack.
SUB_SECS=$(( 3 + 2 + CHANGES * 5 + 6 ))
gssh b "exec /data/demo/goose_demo_sub vtnet1 $SUB_SECS" > "$EV/goose-2guest-sub.txt" 2>&1 &
SUB=$!
sleep 3
gssh a "/data/demo/goose_demo_pub vtnet1 $CHANGES $HEARTBEAT" > "$EV/goose-2guest-pub.txt" 2>&1
SUB_RC=0; wait "$SUB" || SUB_RC=$?

GUEST=b scripts/stop-qemu.sh >/dev/null
GUEST=a scripts/stop-qemu.sh >/dev/null

tshark -r "$PCAP_B" -2 -R goose -w "$EV/goose-2guest.pcap" 2>/dev/null
TX=$(grep -c '^tx ' "$EV/goose-2guest-pub.txt")
RX=$(grep -c '^rx ' "$EV/goose-2guest-sub.txt" || true)
NB=$(tshark -r "$EV/goose-2guest.pcap" 2>/dev/null | wc -l)
NA=$(tshark -r "$PCAP_A" -Y goose 2>/dev/null | wc -l)
{
  echo "# tshark $(tshark --version | head -1 | awk '{print $3}'); evidence pcap = vtnet1 of guest B (receiver side)"
  echo "# file sha256 $(sha256sum "$EV/goose-2guest.pcap" | cut -c1-64)"
  echo "# publisher sent $TX messages; frames on B's NIC: $NB; subscriber printed $RX; subscriber exit code $SUB_RC"
  echo "# guest A's NIC capture has $NA GOOSE frames: filter-dump on A records each frame twice, once sent"
  echo "# and once looped back by the host multicast socket (not committed; see docs/DECISIONS.md)"
  echo
  echo "# NOTE: tshark 4.2.2 marks these frames malformed. Its GOOSE dissector hits its own assertion"
  echo "# (packet-goose.c: recursion_depth <= 100) inside allData after the first data value. All header"
  echo "# fields (EtherType 0x88b8, APPID, gocbRef, TAL, stNum, sqNum, confRev) decode; the hex dump at the"
  echo "# end shows allData (tag ab) = boolean (83), integer (85), utc-time (91). The same assertion hit"
  echo "# the MMS capture (evidence/mms-demo-tshark.txt). Not re-checked with a newer Wireshark."
  echo
  echo "## Protocol hierarchy"
  tshark -r "$EV/goose-2guest.pcap" -q -z io,phs 2>/dev/null | sed -n '/^eth/,/^=/p'
  echo "## All frames: EtherType inside the 802.1Q tag, APPID, stNum, sqNum, value of data set member 0 (trip)"
  tshark -r "$EV/goose-2guest.pcap" -T fields -E header=y -e frame.number -e frame.time_relative \
      -e eth.src -e eth.dst -e vlan.etype -e goose.appid -e goose.stNum -e goose.sqNum -e goose.boolean 2>/dev/null
  echo
  echo "## stNum/sqNum check over the capture (same stNum -> sqNum+1; stNum+1 -> sqNum 0)"
  tshark -r "$EV/goose-2guest.pcap" -T fields -e goose.stNum -e goose.sqNum 2>/dev/null | awk '
      NR==1 {print "frame 1: stNum " $1 " sqNum " $2 " (first)"; s=$1; q=$2; next}
      { r = ($1==s && $2==q+1) ? "ok" : ($1==s+1 && $2==0) ? "STATE CHANGE ok" : "ERROR"; if (r=="ERROR") e++;
        if (r!="ok") print "frame " NR ": stNum " $1 " sqNum " $2 " -> " r; s=$1; q=$2 }
      END {print "frames " NR ", sequence errors " e+0}'
  echo
  echo "## Full decode of the first state-change frame (stNum 2, sqNum 0)"
  tshark -r "$EV/goose-2guest.pcap" -Y 'goose.stNum==2 && goose.sqNum==0' -O eth,vlan,goose 2>/dev/null
  echo "## Hex dump of the same frame"
  tshark -r "$EV/goose-2guest.pcap" -Y 'goose.stNum==2 && goose.sqNum==0' -x 2>/dev/null | sed -n '/^0000/,$p'
} > "$EV/goose-2guest-tshark.txt"

echo "publisher sent $TX, B's NIC saw $NB, subscriber printed $RX"
tail -1 "$EV/goose-2guest-sub.txt"
[ "$SUB_RC" -eq 0 ] && [ "$RX" -eq "$TX" ] && [ "$NB" -eq "$TX" ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
