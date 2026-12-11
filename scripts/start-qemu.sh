#!/usr/bin/env bash
# Boot the mkqnximage QNX image in QEMU (KVM if available) in the background,
# with user-mode networking (no root needed):
#   host 127.0.0.1:$SSH_PORT -> guest tcp/22 (ssh), host 127.0.0.1:$MMS_PORT -> guest tcp/102 (MMS)
# Options (env): EXTRA_FWD="hostfwd=..."  extra forwards
#                PCAP=/path/file.pcap     record all guest NIC traffic (QEMU filter-dump)
set -euo pipefail
source "$(dirname "$0")/env.sh"
OUT="$VM_DIR/output"
[ -f "$OUT/ifs.bin" ] || { echo "No image; run scripts/build-image.sh"; exit 1; }
if [ -f "$OUT/qemu.pid" ] && kill -0 "$(cat "$OUT/qemu.pid")" 2>/dev/null; then
    echo "QEMU already running (pid $(cat "$OUT/qemu.pid"))"; exit 0
fi

ACCEL=(-cpu max)
[ -w /dev/kvm ] && ACCEL=(-enable-kvm -cpu host)
NET="user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22,hostfwd=tcp:127.0.0.1:${MMS_PORT}-:102${EXTRA_FWD:+,$EXTRA_FWD}"
DUMP=()
[ -n "${PCAP:-}" ] && DUMP=(-object "filter-dump,id=dump0,netdev=net0,file=$PCAP")

qemu-system-x86_64 "${ACCEL[@]}" -smp "$VM_CPUS" -m "$VM_RAM" \
    -drive file="$OUT/disk-qemu.vmdk",if=ide,id=drv0 \
    -netdev "$NET" -device virtio-net-pci,netdev=net0 "${DUMP[@]}" \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
    -kernel "$OUT/ifs.bin" -display none -serial file:"$OUT/console.log" \
    -monitor none -pidfile "$OUT/qemu.pid" -daemonize

echo "QEMU started (pid $(cat "$OUT/qemu.pid")); console log: $OUT/console.log${PCAP:+; pcap: $PCAP}"
echo -n "Waiting for ssh on port $SSH_PORT"
for _ in $(seq 1 90); do
    if ssh "${SSH_OPTS[@]}" root@127.0.0.1 true 2>/dev/null; then echo " ready"; exit 0; fi
    echo -n .; sleep 2
done
echo " timed out; see $OUT/console.log"; exit 1
