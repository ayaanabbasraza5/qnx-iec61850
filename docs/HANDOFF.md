# Handoff

## Status (2026-12-11)
- Gate test PASSED: QNX 8.0.0 boots in QEMU 8.2 with KVM (1 GB RAM, 2 vCPU,
  user-mode net, ssh on host 127.0.0.1:2222) and runs a qcc-built x86_64 binary.
  Proof: `evidence/` (build-image.log, qemu-boot.log, hello-build.log, guest-uname.txt, hello-run.txt).
- VM image and guest SSH key live outside git in `~/qnx-work/` (vm/, ssh/).

## How to reproduce
    scripts/build-image.sh   # mkqnximage -> ~/qnx-work/vm/output
    scripts/start-qemu.sh    # boots in background, waits for ssh
    scripts/gate-test.sh     # qcc hello, copy, run; writes evidence/
    scripts/stop-qemu.sh

## Next steps
1. Fetch libiec61850 at a pinned release + SHA-256; cross-compile with qcc (CMake toolchain file).
2. Run MMS server/client examples in the guest (forward tcp/102 via EXTRA_FWD); capture with tshark.
3. GOOSE needs raw Ethernet: check QNX io-sock BPF support; user-mode net cannot carry GOOSE to the host.
4. README with build/run instructions; add LICENSE (GPLv3).
