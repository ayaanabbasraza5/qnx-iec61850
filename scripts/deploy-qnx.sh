#!/usr/bin/env bash
# Strip the QNX-built libiec61850 examples and copy them to the guest
# under /data/iec61850 (bin/ + example config/model files). Expects QEMU running.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
BUILD="$WORK/build/qnx"
SRC="$WORK/src/libiec61850-1.6.2.1"
STAGE="$WORK/stage/iec61850"
DEST=/data/iec61850

rm -rf "$STAGE"; mkdir -p "$STAGE/bin" "$STAGE/cfg"
find "$BUILD/examples" -type f -perm -u+x ! -path '*CMakeFiles*' -print0 |
    while IFS= read -r -d '' f; do
        ntox86_64-strip -o "$STAGE/bin/$(basename "$f")" "$f"
    done
# Config / model files some examples load at run time
find "$SRC/examples" -maxdepth 2 \( -name '*.cfg' -o -name '*.icd' -o -name '*.cid' \) \
    -exec cp {} "$STAGE/cfg/" \;
cp -r "$SRC/examples/server_example_files/vmd-filestore" "$STAGE/cfg/"
cp scripts/guest/selftest.sh "$STAGE/"
du -sh "$STAGE"

ssh "${SSH_OPTS[@]}" root@127.0.0.1 "rm -rf $DEST && mkdir -p $DEST"
tar -C "$STAGE" -cf - . | ssh "${SSH_OPTS[@]}" root@127.0.0.1 "cd $DEST && tar -xf -"
ssh "${SSH_OPTS[@]}" root@127.0.0.1 "ls $DEST/bin | wc -l; df -h /data"
