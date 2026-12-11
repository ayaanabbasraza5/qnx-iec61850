#!/usr/bin/env bash
# GOOSE smoke test inside ONE QNX guest (BPF on vtnet0):
#   goose_observer + goose_subscriber_example listen, goose_publisher_example sends 4 frames
#   (the 4th is deliberately invalid). The guest NIC is recorded with QEMU filter-dump.
# Writes evidence/goose-1guest.txt, evidence/goose-1guest.pcap (GOOSE frames only),
#        evidence/goose-1guest-tshark.txt
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
PCAP="$WORK/goose-1guest.pcap"
EV=evidence

scripts/stop-qemu.sh >/dev/null 2>&1 || true
rm -f "$PCAP"
PCAP="$PCAP" scripts/start-qemu.sh
ssh "${SSH_OPTS[@]}" root@127.0.0.1 'test -x /data/iec61850/bin/goose_publisher_example' || scripts/deploy-qnx.sh

{
  echo "# $(date -u +%FT%TZ) GOOSE in one QNX guest, interface vtnet0 (BPF)"
  ssh "${SSH_OPTS[@]}" root@127.0.0.1 'uname -a; ls -l /dev/bpf; cd /data/iec61850/bin
    ./goose_observer vtnet0 > /tmp/obs.txt 2>&1 &
    ./goose_subscriber_example vtnet0 > /tmp/sub.txt 2>&1 &
    sleep 1
    echo "--- goose_publisher_example vtnet0"; ./goose_publisher_example vtnet0; echo "publisher exit=$?"
    sleep 1; slay -s SIGINT goose_observer goose_subscriber_example; sleep 1
    echo "--- goose_observer output"; cat /tmp/obs.txt
    echo "--- goose_subscriber_example output"; cat /tmp/sub.txt'
} > "$EV/goose-1guest.txt" 2>&1

scripts/stop-qemu.sh >/dev/null
tshark -r "$PCAP" -2 -R goose -w "$EV/goose-1guest.pcap" 2>/dev/null
{
  echo "# tshark $(tshark --version | head -1 | awk '{print $3}'); file sha256 $(sha256sum "$EV/goose-1guest.pcap" | cut -c1-64)"
  echo "## frames (all GOOSE, EtherType 0x88b8 inside an 802.1Q tag)"
  tshark -r "$EV/goose-1guest.pcap" -T fields -E header=y -e frame.number -e eth.src -e eth.dst \
      -e vlan.priority -e vlan.etype -e goose.appid -e goose.gocbRef -e goose.stNum -e goose.sqNum 2>/dev/null
  echo "## full decode of frame 1"
  tshark -r "$EV/goose-1guest.pcap" -c 1 -O eth,vlan,goose 2>/dev/null
} > "$EV/goose-1guest-tshark.txt"
grep -c 'GOOSE event' "$EV/goose-1guest.txt" | sed 's/^/GOOSE events printed by receivers: /'
echo "GOOSE frames in capture: $(tshark -r "$EV/goose-1guest.pcap" 2>/dev/null | wc -l)"
