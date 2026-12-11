#!/usr/bin/env bash
# Decode a GOOSE capture with tshark. Usage: scripts/decode-goose-pcap.sh <file.pcap> > out.txt
# Prints: tshark version and file hash, protocol hierarchy, one line per frame
# (addresses, VLAN, APPID, gocbRef, stNum, sqNum, TAL, boolean values), the
# stNum/sqNum check (same stNum -> sqNum+1; stNum+1 -> sqNum 0), the number of
# frames tshark could not fully decode, and a full decode of the first frame
# and of the first state change (stNum 2, sqNum 0) if there is one.
set -uo pipefail
P="${1:?usage: $0 file.pcap}"
echo "# $(tshark --version | head -1)"
echo "# File: $(basename "$P")  sha256: $(sha256sum "$P" | cut -d' ' -f1)"
echo
echo "## Protocol hierarchy"
tshark -r "$P" -q -z io,phs 2>/dev/null | sed -n '/^eth/,/^=/p'
echo "## Frames"
tshark -r "$P" -T fields -E header=y -e frame.number -e frame.time_relative -e eth.src -e eth.dst \
    -e vlan.priority -e vlan.etype -e goose.appid -e goose.gocbRef -e goose.stNum -e goose.sqNum \
    -e goose.timeAllowedtoLive -e goose.boolean 2>/dev/null
echo
echo "## stNum/sqNum check over the capture (same stNum -> sqNum+1; stNum+1 -> sqNum 0)"
tshark -r "$P" -T fields -e goose.stNum -e goose.sqNum 2>/dev/null | awk '
    NR==1 {print "frame 1: stNum " $1 " sqNum " $2 " (first)"; s=$1; q=$2; next}
    { r = ($1==s && $2==q+1) ? "ok" : ($1==s+1 && $2==0) ? "STATE CHANGE ok" : ($1==1 && $2==0) ? "PUBLISHER RESTART" : "ERROR";
      if (r=="ERROR") e++; if (r!="ok") print "frame " NR ": stNum " $1 " sqNum " $2 " -> " r; s=$1; q=$2 }
    END {print "frames " NR ", sequence errors " e+0}'
echo
N=$(tshark -r "$P" -Y goose 2>/dev/null | wc -l)
BAD=$(tshark -r "$P" -Y '_ws.malformed || _ws.expert.severity >= 8388608' 2>/dev/null | wc -l)
echo "## GOOSE frames: $N; frames tshark marks malformed or as errors: $BAD"
echo
echo "## Full decode of frame 1"
tshark -r "$P" -c 1 -O eth,vlan,goose 2>/dev/null | sed -n '/^Ethernet II/,$p'
SC=$(tshark -r "$P" -Y 'goose.stNum==2 && goose.sqNum==0' -T fields -e frame.number 2>/dev/null | head -1)
if [ -n "$SC" ]; then
    echo "## Full decode of the first state change (frame $SC: stNum 2, sqNum 0)"
    tshark -r "$P" -Y "frame.number==$SC" -O vlan,goose 2>/dev/null | sed -n '/^802.1Q/,$p'
fi
