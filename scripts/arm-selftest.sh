#!/usr/bin/env bash
# aarch64le run (review stretch item): build a QNX 8.0 aarch64le QEMU image
# with mkqnximage, boot it under qemu-system-aarch64 with TCG (no KVM: the
# host is x86_64), copy the aarch64le build of the upstream examples to it and
# run the same 25-check self-test as on x86_64 (scripts/guest/selftest.sh).
# Only the library self-test runs on ARM; the relay demo does not.
# Needs: scripts/build-libiec61850.sh qnx-aarch64le, qemu-system-aarch64.
# Image: $QNX_WORK/vm-arm (not in git). ssh: 127.0.0.1:2224.
# Writes evidence/arm-selftest.txt and evidence/arm-boot.txt (console, no times).
# Needs, for aarch64le in the SDP: startup-qemu-virt (QNX package
# com.qnx.qnx800.target.qemuvirt) and devb-virtio, the virtio block driver
# that mkqnximage's QEMU image starts to mount its disk (QNX package
# com.qnx.qnx800.target.driver.virtio.devb). Without it the guest boots the IFS
# but cannot mount /system or /data (evidence/arm-boot-attempt.txt).
# The ARM image has no security policy: it only runs the library self-test.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
DIR="$WORK/vm-arm"
PORT=2224
BUILD="$WORK/build/qnx-aarch64le"
SRC="$WORK/src/libiec61850-1.6.2.1"
STAGE="$WORK/stage/iec61850-arm"
EV=evidence
command -v qemu-system-aarch64 >/dev/null || { echo "qemu-system-aarch64 not installed: skipped"; exit 2; }
for f in boot/sys/startup-qemu-virt sbin/devb-virtio; do
    [ -e "$QNX_TARGET/aarch64le/$f" ] || { echo "\$QNX_TARGET/aarch64le/$f not installed (QNX package needed): skipped"; exit 2; }
done
[ -d "$BUILD/examples" ] || scripts/build-libiec61850.sh qnx-aarch64le > "$WORK/arm-lib.log" 2>&1

if [ "${SKIP_IMAGE:-0}" != 1 ]; then
    mkdir -p "$DIR"
    ROOTPW="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
    ( cd "$DIR" && mkqnximage --noprompt --type=qemu --arch=aarch64le --hostname=qnx-arm --ip=dhcp \
          --ram=1G --cpu=2 --graphics=no --users="root/$ROOTPW" --ssh-ident="$SSH_KEY.pub" --build ) > "$WORK/arm-image.log" 2>&1
fi
[ -f "$DIR/output/ifs.bin" ] && [ -f "$DIR/output/disk-qemu" ] || { echo "image not built, see $WORK/arm-image.log"; exit 1; }

# Machine and CPU as mkqnximage's own qemu/runimage picks them for this image.
V=$(sed -n "s/^OPT_AARCH64_VERSION='\(.*\)'/\1/p" "$DIR/output/options")
case "$V" in 8.2) MACH=virt-7.2; CPU=cortex-a76 ;; 9) MACH=virt-8.2; CPU=cortex-a710 ;; *) MACH=virt-4.2; CPU=cortex-a57 ;; esac
[ -f "$DIR/qemu.pid" ] && kill "$(cat "$DIR/qemu.pid")" 2>/dev/null || true
rm -f "$DIR/console.log"
qemu-system-aarch64 -machine "$MACH" -cpu "$CPU" -smp 2 -m 1G \
    -drive file="$DIR/output/disk-qemu",format=raw,if=none,id=drv0 -device virtio-blk-device,drive=drv0 \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-device,netdev=net0 \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-device,rng=rng0 \
    -kernel "$DIR/output/ifs.bin" -display none -serial file:"$DIR/console.log" \
    -daemonize -pidfile "$DIR/qemu.pid"
SSHA=(-i "$SSH_KEY" -p $PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)
printf 'Waiting for ssh on port %s (TCG, slow)' $PORT
for i in $(seq 1 120); do
    ssh "${SSHA[@]}" root@127.0.0.1 true 2>/dev/null && break
    printf .; sleep 5
done; echo
ssh "${SSHA[@]}" root@127.0.0.1 true || { echo "guest did not come up"; kill "$(cat "$DIR/qemu.pid")"; exit 1; }

rm -rf "$STAGE"; mkdir -p "$STAGE/bin" "$STAGE/cfg"
find "$BUILD/examples" -type f -perm -u+x ! -path '*CMakeFiles*' -print0 |
    while IFS= read -r -d '' f; do ntoaarch64-strip -o "$STAGE/bin/$(basename "$f")" "$f"; done
find "$SRC/examples" -maxdepth 2 \( -name '*.cfg' -o -name '*.icd' -o -name '*.cid' \) -exec cp {} "$STAGE/cfg/" \;
cp -r "$SRC/examples/server_example_files/vmd-filestore" "$STAGE/cfg/"
cp scripts/guest/selftest.sh "$STAGE/"
ssh "${SSHA[@]}" root@127.0.0.1 "rm -rf /data/iec61850 && mkdir -p /data/iec61850"
tar -C "$STAGE" -cf - . | ssh "${SSHA[@]}" root@127.0.0.1 "cd /data/iec61850 && tar -xf -"
{
  echo "# $(date -u +%F) libiec61850 self-test on QNX 8.0 aarch64le under qemu-system-aarch64 ($MACH, $CPU, TCG, no KVM)"
  echo "# Image: mkqnximage --arch=aarch64le, no security policy; upstream examples built by scripts/build-libiec61850.sh qnx-aarch64le"
  ssh "${SSHA[@]}" root@127.0.0.1 'uname -a; sh /data/iec61850/selftest.sh'
} > "$EV/arm-selftest.txt" 2>&1 || true
kill "$(cat "$DIR/qemu.pid")" 2>/dev/null || true
tr -d '\r' < "$DIR/console.log" > "$EV/arm-boot.txt"
scripts/notime.py fix "$EV/arm-selftest.txt" "$EV/arm-boot.txt"
tail -1 "$EV/arm-selftest.txt"
grep -q ' 0 failed' "$EV/arm-selftest.txt"
