#!/usr/bin/env bash
# Re-decode the committed MMS and GOOSE captures with the installed tshark,
# without re-running the tests. The run-specific header lines of
# goose-2guest-tshark.txt (message counts) are kept. Capture times in the
# pcaps were already replaced by the frame number (scripts/notime.py).
set -euo pipefail
cd "$(dirname "$0")/.."
EV=evidence
scripts/decode-mms-pcap.sh "$EV/mms-demo.pcap" > "$EV/mms-demo-tshark.txt"
scripts/decode-goose-pcap.sh "$EV/goose-1guest.pcap" > "$EV/goose-1guest-tshark.txt"
HDR=$(grep -E '^# (publisher sent|guest A|and once)' "$EV/goose-2guest-tshark.txt")
{
  echo "# evidence pcap = vtnet1 of guest B (receiver side)"
  echo "$HDR"
  echo
  scripts/decode-goose-pcap.sh "$EV/goose-2guest.pcap"
} > "$EV/goose-2guest-tshark.txt.new"
mv "$EV/goose-2guest-tshark.txt.new" "$EV/goose-2guest-tshark.txt"
scripts/notime.py fix "$EV"/{mms-demo,goose-1guest,goose-2guest}-tshark.txt
for f in mms-demo goose-1guest goose-2guest; do
    printf '%-24s %s\n' "$f-tshark.txt" "$(grep -E '^## (MMS PDU count|GOOSE frames:)' "$EV/$f-tshark.txt")"
done
