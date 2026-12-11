# Decisions

- 2026-12-11: Target QNX SDP 8.0 (8.0.6 packages), x86_64, guest run in QEMU 8.2 with KVM on WSL2.
- 2026-12-11: Use QEMU user-mode networking with port forwarding (host 2222 -> guest 22), so no root or bridge is needed.
- 2026-12-11: New standalone repo (not a GitHub fork). Upstream libiec61850 is fetched by pinned URL + SHA-256; we keep only patches, build files and our code. Licence: GPLv3 to match upstream.
- 2026-12-11: Build image with mkqnximage but launch QEMU with our own script (scripts/start-qemu.sh): the stock runimage uses a root-only bridge.
