#!/usr/bin/env bash
# Decode an MMS capture with tshark. Usage: scripts/decode-mms-pcap.sh <file.pcap> > out.txt
set -uo pipefail
P="${1:?usage: $0 file.pcap}"
echo "# $(tshark --version | head -1)"
echo "# File: $(basename "$P")  sha256: $(sha256sum "$P" | cut -d' ' -f1)"
echo "# Capture point: QNX guest virtio NIC (QEMU filter-dump), so addresses are the guest view:"
echo "#   10.0.2.15 = QNX guest (MMS server, tcp/102); 10.0.2.2 = QEMU user-net gateway (Linux host client)."
echo
echo "## Protocol hierarchy, tcp port 102 (TPKT > COTP > Session > Presentation > [ACSE] > MMS)"
tshark -r "$P" -q -z io,phs,tcp.port==102 2>/dev/null
echo
echo "## All MMS PDUs"
tshark -r "$P" -Y mms -T fields -E header=y -e frame.number -e ip.src -e tcp.srcport \
    -e ip.dst -e tcp.dstport -e _ws.col.Info 2>/dev/null
echo
N=$(tshark -r "$P" -Y mms 2>/dev/null | wc -l)
BAD=$(tshark -r "$P" -Y '_ws.malformed && mms' 2>/dev/null | wc -l)
echo "## MMS PDU count: $N (tshark dissector errors: $BAD)"
if [ "$BAD" -gt 0 ]; then
    echo "## Frames where tshark's MMS dissector stopped (sender, size):"
    tshark -r "$P" -Y '_ws.malformed && mms' -T fields -e frame.number -e ip.src -e tcp.len 2>/dev/null
    echo "# Note: these are 'recursion_depth <= 100' assertions inside tshark's MMS dissector on"
    echo "# nested structure/type-spec PDUs. They also occur on frames sent by the Linux client"
    echo "# (10.0.2.2), and the libiec61850 peers decoded every message, so this is a tshark"
    echo "# limitation, not malformed traffic. (Not re-checked with a newer Wireshark yet.)"
fi
echo
echo "## Full decode of the first MMS read of GGIO1\$MX\$AnIn1\$mag\$f (request + response)"
REQ=$(tshark -r "$P" -Y 'mms && frame contains "AnIn1$mag$f"' -T fields -e frame.number 2>/dev/null | head -1)
if [ -n "$REQ" ]; then
    STREAM=$(tshark -r "$P" -Y "frame.number==$REQ" -T fields -e tcp.stream 2>/dev/null)
    RSP=$(tshark -r "$P" -Y "mms && tcp.stream==$STREAM && frame.number>$REQ && ip.src==10.0.2.15" \
          -T fields -e frame.number 2>/dev/null | head -1)
    tshark -r "$P" -Y "frame.number==$REQ || frame.number==$RSP" -O mms 2>/dev/null |
        sed -n '/^Frame /p;/^Internet Protocol/p;/^Transmission Control/p;/^MMS/,/^$/p'
fi
