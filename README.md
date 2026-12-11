# qnx-iec61850
IEC 61850 (MMS + GOOSE) for QNX 8.0 - QNX Global Hackathon 2026

A port of [libiec61850](https://github.com/mz-automation/libiec61850) (v1.6.2.1, GPLv3) to
**QNX SDP 8.0** on **x86_64**, run under **QEMU/KVM**. Category: Open-Source Contribution & Ports.

This repo is not a fork. It fetches the upstream release tarball by pinned URL and SHA-256,
then applies a few small patches kept in [`patches/`](patches/README.md).

## Status

| What | Result | Proof |
|---|---|---|
| QNX 8.0 image boots in QEMU/KVM, qcc-built program runs | PASS | [`evidence/guest-uname.txt`](evidence/guest-uname.txt), [`evidence/hello-run.txt`](evidence/hello-run.txt) |
| Upstream fetch, checksum verified, patches apply | PASS | [`evidence/fetch-upstream.log`](evidence/fetch-upstream.log) |
| libiec61850 + 39 examples cross-compile for QNX with qcc | PASS | [`evidence/qnx-build-summary.txt`](evidence/qnx-build-summary.txt), [`evidence/qnx-build.log`](evidence/qnx-build.log) |
| Example-based self-test on QNX (MMS server/client) | 25/25 | [`evidence/qnx-selftest.txt`](evidence/qnx-selftest.txt) (Linux reference: [`evidence/linux-selftest.txt`](evidence/linux-selftest.txt)) |
| Linux MMS client reads and controls the QNX MMS server (port 102) | PASS | [`evidence/mms-demo-client.txt`](evidence/mms-demo-client.txt), [`evidence/mms-demo-server.txt`](evidence/mms-demo-server.txt) |
| tshark decodes the captured traffic as MMS | PASS | [`evidence/mms-demo.pcap`](evidence/mms-demo.pcap), [`evidence/mms-demo-tshark.txt`](evidence/mms-demo-tshark.txt) |
| GOOSE publish + subscribe in one QNX guest (BPF on vtnet0, patches 0005/0006) | PASS | [`evidence/goose-1guest.txt`](evidence/goose-1guest.txt), [`evidence/goose-1guest.pcap`](evidence/goose-1guest.pcap), [`evidence/goose-1guest-tshark.txt`](evidence/goose-1guest-tshark.txt) |
| GOOSE between two QNX guests | in progress | |

## Requirements

- Linux host (tested on Ubuntu 24.04 under WSL2) with KVM, QEMU 8.2, cmake, gcc, tshark.
- QNX SDP 8.0 installed with QNX Software Center (needs your own myQNX account and licence).
- No root is needed: QEMU uses user-mode networking.

## Build and run

```bash
source ~/qnx800/qnxsdp-env.sh          # QNX SDP 8.0 environment (qcc, mkqnximage)
scripts/build-image.sh                  # QNX 8.0 x86_64 QEMU image (mkqnximage)
scripts/fetch-upstream.sh               # download v1.6.2.1, check SHA-256, apply patches
scripts/build-libiec61850.sh host       # native Linux build (host MMS client)
scripts/build-libiec61850.sh qnx        # cross-compile with qcc (cmake/qnx800-x86_64.cmake)
scripts/start-qemu.sh                   # boot guest; ssh on 127.0.0.1:2222, MMS on 127.0.0.1:10102
scripts/deploy-qnx.sh                   # copy examples to /data/iec61850 in the guest
scripts/mms-demo.sh                     # host client <-> QNX server, capture + tshark decode
scripts/stop-qemu.sh
```

Scratch files (downloads, builds, VM image) go to `~/qnx-work`, outside the repo.

## Layout

- `cmake/` QNX 8.0 CMake toolchain file
- `patches/` our changes to upstream, one topic per patch
- `scripts/` image, build, deploy, test and capture scripts
- `evidence/` logs and captures backing every claim above
- `docs/DECISIONS.md` decision log, `docs/HANDOFF.md` current status

## Licence

GPL-3.0, the same as libiec61850. See [`LICENSE`](LICENSE).
QNX is a trademark of BlackBerry Limited. This project is not affiliated with QNX or MZ Automation.
