# qnx-iec61850

**Demonstration only. Not for use in a real substation or any safety-related system.**

IEC 61850 (MMS + GOOSE) for QNX 8.0 - QNX Global Hackathon 2026

A port of [libiec61850](https://github.com/mz-automation/libiec61850) (v1.6.2.1, GPLv3) to
**QNX SDP 8.0** on **x86_64**, run under **QEMU/KVM**, plus a small protection-relay demo built on
it. Category: Open-Source Contribution & Ports.

This repo is not a fork. It fetches the upstream release tarball by pinned URL and SHA-256,
then applies a few small patches kept in [`patches/`](patches/README.md).

## What the demo does

Two QNX guests on a QEMU socket network. The image enforces a QNX security policy
([`policy/secpol.txt`](policy/secpol.txt)); every demo program runs as non-root with its own type.

```
host: mmsctl (MMS client) ---- MMS, port 102 ----+------------------------------+
                                                 |                              |
guest A                                          v            guest B           v
  slm --(restarts)--> relay (uid 1102)                          breaker (uid 1103)
                      overcurrent logic, SCHED_FIFO               opens on trip, closed over MMS,
                      thread on timer pulses                      alarm when GOOSE is lost
                        | write                                     ^ read
                        v                                           |
                      /dev/goose                                  /dev/goose
                      goose_guard (uid 1101)                      goose_guard (uid 1101)
                        | the only BPF user, GOOSE frames only      ^
                        v                                           |
                      /dev/bpf -- vtnet1 ======= GOOSE (0x88B8) ======= vtnet1 -- /dev/bpf
```

## Status

All results below come from the image built by `scripts/build-image.sh`, which enforces the
security policy.

| What | Result | Proof |
|---|---|---|
| QNX 8.0 image boots in QEMU/KVM, qcc-built program runs | PASS | [`evidence/guest-uname.txt`](evidence/guest-uname.txt), [`evidence/hello-run.txt`](evidence/hello-run.txt) |
| Upstream fetch, checksum verified, patches apply | PASS | [`evidence/fetch-upstream.log`](evidence/fetch-upstream.log) |
| libiec61850 + 39 examples cross-compile for QNX x86_64 with qcc | PASS | [`evidence/qnx-build-summary.txt`](evidence/qnx-build-summary.txt), [`evidence/qnx-build.log`](evidence/qnx-build.log) |
| Example-based self-test on QNX (MMS server/client) | 25/25 | [`evidence/qnx-selftest.txt`](evidence/qnx-selftest.txt) (Linux reference: [`evidence/linux-selftest.txt`](evidence/linux-selftest.txt)) |
| Linux MMS client reads and controls the QNX MMS server (port 102) | PASS | [`evidence/mms-demo-client.txt`](evidence/mms-demo-client.txt), [`evidence/mms-demo-server.txt`](evidence/mms-demo-server.txt) |
| tshark decodes the captured traffic as MMS | 68 MMS PDUs, 0 decode errors (tshark 4.6.9) | [`evidence/mms-demo.pcap`](evidence/mms-demo.pcap), [`evidence/mms-demo-tshark.txt`](evidence/mms-demo-tshark.txt) |
| GOOSE publish + subscribe in one QNX guest (BPF on vtnet0, patches 0005/0006) | PASS | [`evidence/goose-1guest.txt`](evidence/goose-1guest.txt), [`evidence/goose-1guest.pcap`](evidence/goose-1guest.pcap), [`evidence/goose-1guest-tshark.txt`](evidence/goose-1guest-tshark.txt) |
| GOOSE between two QNX guests: 25/25 messages received, stNum +1 and sqNum reset to 0 on each of 2 state changes, 0 sequence errors | PASS | [`evidence/goose-2guest-sub.txt`](evidence/goose-2guest-sub.txt), [`evidence/goose-2guest-pub.txt`](evidence/goose-2guest-pub.txt), [`evidence/goose-2guest-setup.txt`](evidence/goose-2guest-setup.txt) |
| tshark decodes the two-guest capture as GOOSE (EtherType 0x88B8 in an 802.1Q tag), data values included, same stNum/sqNum sequence | 25 frames, 0 decode errors | [`evidence/goose-2guest.pcap`](evidence/goose-2guest.pcap), [`evidence/goose-2guest-tshark.txt`](evidence/goose-2guest-tshark.txt) |
| Relay: fault written over MMS trips the relay; GOOSE trip opens the breaker on guest B; close refused while tripped; breaker closed over MMS after the fault clears. Protection logic in a SCHED_FIFO thread woken by CLOCK_MONOTONIC timer pulses (MsgReceivePulse); events in slog2. Trip path at SCHED_FIFO 40 on both guests | 19/19 | [`evidence/relay-trip.txt`](evidence/relay-trip.txt), [`evidence/trip-priorities.txt`](evidence/trip-priorities.txt), [`evidence/relay-run-slog2.txt`](evidence/relay-run-slog2.txt), [`evidence/relay-run.pcap`](evidence/relay-run.pcap), [`evidence/relay-run-tshark.txt`](evidence/relay-run-tshark.txt) |
| GOOSE supervision: relay paused 3 s, breaker raises an alarm when no valid message arrives within TAL (2000 ms), readable over MMS and in slog2; cleared when messages resume | 7/7 | [`evidence/goose-alarm.txt`](evidence/goose-alarm.txt), [`evidence/relay-run-breaker.txt`](evidence/relay-run-breaker.txt) |
| Self-healing: relay killed 3 times with SIGKILL, QNX slm restarts it each time, the breaker accepts each restarted publisher and raises no lost-GOOSE alarm, so each restart finished within the 2000 ms TAL | PASS | [`evidence/selfheal.txt`](evidence/selfheal.txt), [`evidence/selfheal-slog2.txt`](evidence/selfheal-slog2.txt), [`evidence/selfheal-tshark.txt`](evidence/selfheal-tshark.txt) |
| Raw Ethernet only through the `/dev/goose` resource manager; programs non-root with their own secpol types; a root process of type `intruder_t` is refused `/dev/bpf` and `/dev/goose`; the relay's and breaker's uids are refused `/dev/bpf`; the guard refuses a non-GOOSE frame; the trip still works; ssh refuses password and keyboard-interactive login | 11/11 | [`evidence/secpol-test.txt`](evidence/secpol-test.txt), [`policy/secpol.txt`](policy/secpol.txt) |
| Library, patches and our apps cross-compile for aarch64le (compile only, **not run**) | PASS | [`evidence/aarch64-build.txt`](evidence/aarch64-build.txt) |
| End-to-end demo script (`scripts/demo.sh`) | 13/13 steps | [`evidence/demo-run.txt`](evidence/demo-run.txt) |

No measured times are published. The QNX non-commercial licence (v7, clause 4.6(i)) forbids
publishing the results of a performance or functional evaluation of the QNX software without
BlackBerry's written approval, so the tests report pass/fail against configured thresholds, and
`scripts/notime.py` strips clock times from the logs and captures. Details:
[`evidence/qnx-licence-check.txt`](evidence/qnx-licence-check.txt).

## Not done or not tested

- The root ssh login can still open `/dev/bpf`. It needs a channel to io-sock for ssh, io-sock
  serves `/dev/bpf` on the same channel, and root passes the ACL. A deployed image would have no
  root login. See the comments at the end of [`policy/secpol.txt`](policy/secpol.txt).
- slm is started from the demo scripts, not from the boot script, and nothing restarts slm,
  goose_guard or the breaker if they die. Only the relay is supervised.
- The ARM build was compiled only. Nothing ran on ARM hardware or an ARM emulator.
- TLS (mbedTLS is not built), R-GOOSE, Sampled Values. No timing figures (see above).
- In the BSD Ethernet HAL, `Ethernet_setMode` and `Ethernet_addMulticastAddress` are still empty
  (promiscuous mode covers them). The upstream `goose_observer` prints VLAN priority 0 although
  the frames carry 4 (not investigated).

## Requirements

- Linux host (tested on Ubuntu 24.04 under WSL2) with KVM, QEMU 8.2, cmake, gcc, tshark 4.4 or
  newer (4.2.2 cannot decode the GOOSE data values).
- QNX SDP 8.0 installed with QNX Software Center (needs your own myQNX account and licence),
  including the Security Policy target packages.
- No root is needed: QEMU uses user-mode and socket networking.

## Build and run

```bash
source ~/qnx800/qnxsdp-env.sh          # QNX SDP 8.0 environment (qcc, mkqnximage)
scripts/build-image.sh                  # QNX 8.0 x86_64 QEMU image with the security policy (mkqnximage)
scripts/fetch-upstream.sh               # download v1.6.2.1, check SHA-256, apply patches
scripts/build-libiec61850.sh host       # native Linux build (host MMS client)
scripts/build-libiec61850.sh qnx        # cross-compile with qcc (cmake/qnx800-x86_64.cmake)
scripts/build-apps.sh host              # mmsctl for the host
scripts/build-apps.sh qnx               # relay, breaker, goose_guard, net_probe, GOOSE demo programs
scripts/start-qemu.sh                   # boot guest A; ssh on 127.0.0.1:2222, MMS on 127.0.0.1:10102
scripts/deploy-qnx.sh                   # copy examples to /data/iec61850 in the guest
ssh -i ~/qnx-work/ssh/id_ed25519 -p 2222 root@127.0.0.1 'sh /data/iec61850/selftest.sh'   # 25 checks
scripts/stop-qemu.sh
scripts/mms-demo.sh                     # host client <-> QNX server, capture + tshark decode
scripts/goose-1guest.sh                 # GOOSE publish/subscribe inside one guest
scripts/goose-2guest.sh                 # two guests: A publishes, B subscribes, capture + tshark decode
scripts/relay-test.sh                   # relay trip and GOOSE supervision (parts 1 and 2)
scripts/selfheal-test.sh                # relay killed 3 times, slm restarts it
scripts/secpol-test.sh                  # security policy and negative tests
scripts/build-aarch64-check.sh          # aarch64le compile check (not run)
scripts/demo.sh                         # the whole story, one line per step (DEMO_PAUSE=2 for video)
```

The two-guest scripts boot guest B from a fresh copy of guest A's disk
(`scripts/make-guest-b.sh`). Each guest gets 1 GB RAM and a second NIC (`vtnet1`) on a QEMU
socket network (UDP multicast 230.0.0.1:12345 on 127.0.0.1). Guest B uses ssh port 2223 and
MMS port 10103. `scripts/redecode-pcaps.sh` re-decodes the committed MMS and GOOSE captures
without re-running the tests.

Scratch files (downloads, builds, VM image) go to `~/qnx-work`, outside the repo.

## Layout

- `cmake/` QNX 8.0 CMake toolchain files (x86_64, aarch64le)
- `patches/` our changes to upstream, one topic per patch
- `apps/relay/` relay, breaker, mmsctl and the QNX helpers (slog2, timer pulses, SCHED_FIFO)
- `apps/goose-guard/` the `/dev/goose` resource manager, its HAL client, and net_probe
- `apps/goose-demo/` GOOSE test publisher and subscriber
- `policy/secpol.txt` the security policy compiled into the image
- `scripts/` image, build, deploy, test and capture scripts; `scripts/guest/` files used on the guest
- `evidence/` logs and captures backing every claim above
- `docs/DECISIONS.md` decision log, `docs/HANDOFF.md` current status

## Licence

GPL-3.0, the same as libiec61850. See [`LICENSE`](LICENSE).
QNX is a trademark of BlackBerry Limited. This project is not affiliated with QNX or MZ Automation.
