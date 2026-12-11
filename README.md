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
| GOOSE between two QNX guests: A publishes, B subscribes; 25/25 messages received, stNum +1 and sqNum reset to 0 on each of 2 state changes, 0 sequence errors | PASS | [`evidence/goose-2guest-sub.txt`](evidence/goose-2guest-sub.txt), [`evidence/goose-2guest-pub.txt`](evidence/goose-2guest-pub.txt), [`evidence/goose-2guest-setup.txt`](evidence/goose-2guest-setup.txt) |
| tshark decodes the two-guest capture as GOOSE (EtherType 0x88B8 in an 802.1Q tag) with the same stNum/sqNum sequence | PASS, see note | [`evidence/goose-2guest.pcap`](evidence/goose-2guest.pcap), [`evidence/goose-2guest-tshark.txt`](evidence/goose-2guest-tshark.txt) |

Note: tshark 4.2.2 marks the GOOSE frames, and 9 of the 68 MMS PDUs, as malformed. Its dissector
hits an internal assertion (`recursion_depth <= 100`) after decoding the header fields. The raw
bytes and the QNX receivers show the full content. A newer Wireshark has not been tried.

Not done yet: the protection-relay application, a QNX security policy, TLS (mbedTLS is not
built), R-GOOSE, Sampled Values tests and any timing measurements.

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
ssh -i ~/qnx-work/ssh/id_ed25519 -p 2222 root@127.0.0.1 'sh /data/iec61850/selftest.sh'   # 25 checks
scripts/stop-qemu.sh
scripts/mms-demo.sh                     # boots the guest, host client <-> QNX server, capture + tshark decode
scripts/goose-1guest.sh                 # GOOSE publish/subscribe inside one guest
scripts/build-apps.sh qnx               # our GOOSE demo programs (apps/goose-demo)
scripts/goose-2guest.sh                 # two guests: A publishes, B subscribes, capture + tshark decode
```

`goose-2guest.sh` creates guest B from a copy of guest A's disk (`scripts/make-guest-b.sh`).
Each guest gets 1 GB RAM and a second NIC (`vtnet1`) on a QEMU socket network
(UDP multicast 230.0.0.1:12345 on 127.0.0.1). Guest B's ssh port is 2223.

Scratch files (downloads, builds, VM image) go to `~/qnx-work`, outside the repo.

## Layout

- `cmake/` QNX 8.0 CMake toolchain file
- `patches/` our changes to upstream, one topic per patch
- `apps/` our programs (GOOSE demo publisher and subscriber), built against the patched library
- `scripts/` image, build, deploy, test and capture scripts
- `evidence/` logs and captures backing every claim above
- `docs/DECISIONS.md` decision log, `docs/HANDOFF.md` current status

## Licence

GPL-3.0, the same as libiec61850. See [`LICENSE`](LICENSE).
QNX is a trademark of BlackBerry Limited. This project is not affiliated with QNX or MZ Automation.
