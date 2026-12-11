#!/usr/bin/env bash
# Boot the mkqnximage QNX image in QEMU (KVM if available) in the background,
# with user-mode networking (no root needed):
#   host 127.0.0.1:$SSH_PORT -> guest tcp/22 (ssh), host 127.0.0.1:$MMS_PORT -> guest tcp/102 (MMS)
# Options (env): GUEST=a|b                 which guest (see env.sh; b uses its own disk copy)
#                IMAGE=dev|prod           prod: boot $WORK/vm-prod-$GUEST (no sshd); wait for the
#                                         boot-done line on the serial console instead of ssh
#                EXTRA_FWD="hostfwd=..."  extra forwards
#                PCAP=/path/file.pcap     record all traffic of the user-mode NIC (QEMU filter-dump)
#                GOOSE_NET="mcast=..."    add a 2nd NIC (guest vtnet1) on a QEMU socket network
#                GOOSE_MAC=52:54:00:..    MAC of that NIC
#                GOOSE_PCAP=/path.pcap    record all traffic of the 2nd NIC (QEMU filter-dump)
set -euo pipefail
source "$(dirname "$0")/env.sh"
OUT="$VM_DIR/output"
ST="$STATE_DIR"
[ -f "$OUT/ifs.bin" ] || { echo "No image; run scripts/build-image.sh"; exit 1; }
[ -f "$ST/disk-qemu" ] || { echo "No disk in $ST (guest b: run scripts/make-guest-b.sh)"; exit 1; }
if [ -f "$ST/qemu.pid" ] && kill -0 "$(cat "$ST/qemu.pid")" 2>/dev/null; then
    echo "QEMU guest $GUEST already running (pid $(cat "$ST/qemu.pid"))"; exit 0
fi

# The disk is the raw file disk-qemu. mkqnximage also writes a monolithicFlat
# disk-qemu.vmdk descriptor for it, but QEMU 8.2 adds a parentCID line to that
# 512-byte descriptor on every boot until the extent line is cut off and the
# guest cannot mount its partitions. So the descriptor is not used.
ACCEL=(-cpu max)
[ -w /dev/kvm ] && ACCEL=(-enable-kvm -cpu host)
NET="user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22,hostfwd=tcp:127.0.0.1:${MMS_PORT}-:102${EXTRA_FWD:+,$EXTRA_FWD}"
DUMP=()
[ -n "${PCAP:-}" ] && DUMP=(-object "filter-dump,id=dump0,netdev=net0,file=$PCAP")
NIC2=()
if [ -n "${GOOSE_NET:-}" ]; then
    NIC2=(-netdev "socket,id=net1,$GOOSE_NET" -device "virtio-net-pci,netdev=net1${GOOSE_MAC:+,mac=$GOOSE_MAC}")
    [ -n "${GOOSE_PCAP:-}" ] && NIC2+=(-object "filter-dump,id=dump1,netdev=net1,file=$GOOSE_PCAP")
fi

qemu-system-x86_64 "${ACCEL[@]}" -smp "$VM_CPUS" -m "$VM_RAM" \
    -drive file="$ST/disk-qemu",format=raw,if=ide,id=drv0 \
    -netdev "$NET" -device virtio-net-pci,netdev=net0 "${DUMP[@]}" "${NIC2[@]}" \
    -object rng-random,filename=/dev/urandom,id=rng0 -device virtio-rng-pci,rng=rng0 \
    -kernel "$OUT/ifs.bin" -display none -serial file:"$ST/console.log" \
    -monitor unix:"$ST/monitor.sock",server,nowait -pidfile "$ST/qemu.pid" -daemonize

echo "QEMU guest $GUEST started (pid $(cat "$ST/qemu.pid")); console log: $ST/console.log${PCAP:+; pcap: $PCAP}${GOOSE_PCAP:+; goose pcap: $GOOSE_PCAP}"
if [ "$IMAGE" = prod ]; then
    echo -n "Waiting for the boot-done line on the console"
    for _ in $(seq 1 90); do
        if grep -q 'qnx-iec61850: boot done' "$ST/console.log" 2>/dev/null; then echo " ready"; exit 0; fi
        echo -n .; sleep 2
    done
    echo " timed out; see $ST/console.log"; exit 1
fi
echo -n "Waiting for ssh on port $SSH_PORT"
for _ in $(seq 1 90); do
    if ssh "${SSH_OPTS[@]}" root@127.0.0.1 true 2>/dev/null; then echo " ready"; exit 0; fi
    echo -n .; sleep 2
done
echo " timed out; see $ST/console.log"; exit 1
