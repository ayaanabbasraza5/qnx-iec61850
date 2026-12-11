#!/usr/bin/env bash
# MMS interop demo: IEC 61850 server_example_basic_io runs on QNX (guest tcp/102);
# the Linux-built clients connect from the host via 127.0.0.1:$MMS_PORT.
# All guest NIC traffic is recorded with QEMU filter-dump and decoded with tshark.
# Writes evidence/mms-demo-*.{txt,pcap}. Restarts QEMU (needed to attach the dump).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
HOSTBIN="$WORK/build/host/examples"
EV=evidence
PCAP="$WORK/mms-demo.pcap"
SSH=(ssh "${SSH_OPTS[@]}" root@127.0.0.1)

scripts/stop-qemu.sh
rm -f "$PCAP"
PCAP="$PCAP" scripts/start-qemu.sh
"${SSH[@]}" test -x /data/iec61850/bin/server_example_basic_io || scripts/deploy-qnx.sh >/dev/null

# Server runs in the foreground of a background ssh session (QNX sshd keeps the
# session open for background children, so nohup ... & would block ssh).
"${SSH[@]}" -n 'uname -a; cd /data/iec61850/cfg && exec ../bin/server_example_basic_io 102' \
    > "$WORK/mms-server.out" 2>&1 &
SRV_SSH=$!
sleep 2

{
    echo "# Host (Linux) clients -> 127.0.0.1:$MMS_PORT -> QEMU user-net -> QNX guest tcp/102"
    echo "# host: $(uname -srm)   date: $(date -u +%F)"
    echo; echo "## mms_utility -i -d (server identity, domains)"
    "$HOSTBIN/mms_utility/mms_utility" -h 127.0.0.1 -p "$MMS_PORT" -i -d
    echo; echo "## mms_utility -t simpleIOGenericIO (domain directory, first 15 lines)"
    "$HOSTBIN/mms_utility/mms_utility" -h 127.0.0.1 -p "$MMS_PORT" -t simpleIOGenericIO | head -15 || true
    for v in 'GGIO1$MX$AnIn1$mag$f' 'GGIO1$MX$AnIn2$mag$f' 'GGIO1$ST$SPCSO1$stVal' 'GGIO1$DC$NamPlt$vendor'; do
        echo; echo "## mms_utility read $v"
        "$HOSTBIN/mms_utility/mms_utility" -h 127.0.0.1 -p "$MMS_PORT" -a simpleIOGenericIO -r "$v"
    done
    echo; echo "## iec61850_client_example4 (read data set LLN0.AnalogueValues)"
    "$HOSTBIN/iec61850_client_example4/iec61850_client_example4" 127.0.0.1 "$MMS_PORT"
    echo; echo "## client_example_control (control operations, first 12 lines)"
    "$HOSTBIN/iec61850_client_example_control/client_example_control" 127.0.0.1 "$MMS_PORT" | head -12 || true
} > "$EV/mms-demo-client.txt" 2>&1

"${SSH[@]}" 'pidin -p server_example_basic_io ar; slay -s SIGINT server_example_basic_io' > "$WORK/mms-server-ps.out" 2>&1 || true
wait "$SRV_SSH" || true
{ echo "## QNX process list while the clients ran, then server output"; cat "$WORK/mms-server-ps.out" "$WORK/mms-server.out"; } \
    > "$EV/mms-demo-server.txt"
scripts/stop-qemu.sh          # flushes and closes the pcap

tshark -r "$PCAP" -2 -R "tcp.port==102" -w "$EV/mms-demo.pcap" 2>/dev/null   # keep only MMS (drop the ssh session)
scripts/notime.py pcap "$EV/mms-demo.pcap" "$EV/mms-demo.pcap"
scripts/decode-mms-pcap.sh "$EV/mms-demo.pcap" > "$EV/mms-demo-tshark.txt"
scripts/notime.py fix "$EV"/mms-demo-*.txt
grep -E "MMS PDU count" "$EV/mms-demo-tshark.txt"
