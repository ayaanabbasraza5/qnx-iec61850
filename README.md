# qnx-iec61850: IEC 61850 GOOSE and MMS on QNX 8.0

**Demonstration project, not certified for use in a real substation or any safety-related system.**

This repository ports the open-source libiec61850 library to QNX 8.0 and runs a protection
relay and circuit breaker demo on two QNX guests in QEMU.

IEC 61850 is the standard that substations use to protect their equipment. A protection relay
sees a fault and sends a GOOSE trip message over Ethernet, and the breaker opens. MMS is the
client/server side of the same standard, used to read values and send commands. libiec61850
had no QNX build before this port (patch 0001 adds the platform). With the port, a QNX 8.0
system can use an open-source IEC 61850 library, and the demo shows how QNX's own tools keep
raw Ethernet access inside one small, supervised program.

- **The port.** libiec61850 v1.6.2.1 builds for QNX 8.0 x86_64 and aarch64le with eight
  patches ([`patches/README.md`](patches/README.md)). The library self-test passes 25 of 25 on
  both, and on Linux.
- **Two bugs found and fixed in the library's GOOSE receiver.** A VLAN tag decoding error
  (patch 0007) and a one-byte read past the end of a frame, found by fuzzing (patch 0008).
  See [Bugs found in the library](#bugs-found-in-the-library).
- **Security.** Of the demo's programs, only `goose_guard`, a QNX resource manager, may open
  raw Ethernet; the relay and the breaker go through it. A QNX security policy enforces this,
  and a root process confined to another type is refused. The guard adds replay protection
  and optional GOOSE authentication that follows the idea of IEC 62351-6. See
  [Security](#security).
- **Tests.** Unit tests, fuzzing with ASan and UBSan, static analysis, a hardening check, a
  2-hour soak test and the tests on QNX in QEMU. The last two full runs passed 27 of 27 and
  28 of 28 steps (authentication off and on). See [Evidence](#evidence).
- **Evidence.** Every result in this README points to a file in [`evidence/`](evidence/).

## See it working

- **In a browser:** the [web demo](https://ayaanabbasraza5.github.io/qnx-iec61850/demo/)
  replays the test runs step by step, each step with the evidence line behind it. The page
  does not run QNX.
- **In two minutes, without the QNX SDP:** decode the committed network captures with tshark
  ([Verify in two minutes](#verify-in-two-minutes)).
- **On QNX 8.0:** the [codelab](https://ayaanabbasraza5.github.io/qnx-iec61850/codelab/)
  builds a small version of the guard step by step, and
  [Full build and run](#full-build-and-run) runs every test and the demo.

Upstream: https://github.com/mz-automation/libiec61850 (v1.6.2.1, GPL-3.0). This repository
is not a fork: it downloads the upstream release by pinned URL and SHA-256 and applies the
patches in [`patches/`](patches/README.md).

![Architecture: two QNX guests; goose_guard owns /dev/bpf and serves /dev/goose to the relay and the breaker](docs/img/architecture.svg)

## Verify in two minutes

No QNX SDP is needed, only git and tshark 4.6 or newer (the decodes here were made with 4.6.9;
tshark 4.2.2 stopped with assertion errors on these captures). The captures in `evidence/` were
taken on the GOOSE network between the two QNX guests.

```bash
git clone https://github.com/ayaanabbasraza5/qnx-iec61850
cd qnx-iec61850
scripts/decode-goose-pcap.sh evidence/relay-run.pcap | head -30
```

Frame 5 is the relay's trip: stNum goes from 1 to 2, sqNum starts again at 0, and the data
value turns `True`. The test run's own decode of the same frames is
[`evidence/relay-run-tshark.txt`](evidence/relay-run-tshark.txt).

A signed frame from the production images (authentication on) carries a 56-byte extension
after the GOOSE data:

```bash
tshark --disable-protocol prp -r evidence/prod.pcap -Y 'goose.stNum==2 && goose.sqNum==0' \
       -T fields -e goose.stNum -e goose.reserve1 -e vlan.trailer
```

`goose.reserve1` is `0x0038` (56, the extension length), and the trailer ends with the
HMAC-SHA256 value. The pass/fail tables of the last full runs are
[`evidence/test-all.txt`](evidence/test-all.txt) (authentication off on the development image)
and [`evidence/auth-on/test-all.txt`](evidence/auth-on/test-all.txt) (on).

All of tier 1 (host build of the patched library, the self-test on Linux, unit tests, static
analysis, a short fuzz run, re-decoding every committed capture) is `scripts/test-all.sh 1`.
It needs cmake, gcc, clang, cppcheck, python3 and tshark, and takes longer than the two
commands above. The secret scan step runs only if gitleaks is installed: put the gitleaks
8.30.1 release binary in `~/qnx-work/bin/` or on your `PATH` (the download and its SHA-256
are in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)). GitHub Actions runs tier 1 on
every push.

## Full build and run

| What | Version used |
|---|---|
| QNX SDP | 8.0, baseline `8.0.0.00141T202311271501L`, qcc 12.2.0 (as `scripts/preflight.sh` prints it) |
| Target | QNX 8.0 x86_64 in QEMU 8.2 with KVM (TCG works but is slower); the library self-test also on QNX 8.0 aarch64le in qemu-system-aarch64 (TCG) |
| Toolchain | qcc, through `cmake/qnx800-x86_64.cmake` and `cmake/qnx800-aarch64le.cmake` |
| Host | Ubuntu 24.04 under WSL2; no root needed (QEMU user-mode and socket networking) |

The QNX SDP needs your own myQNX account and licence. Install it with QNX Software Center,
including the security policy and QEMU target packages. Nothing from the SDP is in this
repository.

```bash
scripts/preflight.sh                    # tool versions, SDP baseline, KVM or TCG, highest tier
scripts/test-all.sh 3                   # every build and test, pass/fail table at the end
GOOSE_AUTH=1 scripts/demo.sh            # the demo with authentication on
```

| Tier | Needs | Runs |
|---|---|---|
| 1 | Linux host tools only | host build, 25-check self-test on Linux, unit tests (ASan/UBSan), static analysis, secret scan, short fuzz run, capture re-decode, no-times check |
| 2 | tier 1 + QNX SDP | cross-builds for QNX x86_64 and aarch64le, hardening check with qchecksec |
| 3 | tier 2 + QEMU (KVM if possible) | QNX images, every QEMU test, the demo, the production images |

Tier 1 takes minutes. Tier 3 builds three images and boots the guests many times, so plan for
a long run. Scratch files (downloads, builds, images, keys) go to `~/qnx-work`, outside the
repository; set `QNX_WORK` to use another folder, and `QNX_SDP` if the SDP is not in
`~/qnx800`. `scripts/test-all.sh` lists the script behind each step.

## What the demo shows

`GOOSE_AUTH=1 scripts/demo.sh` prints one line per step. The last run is
[`evidence/auth-on/demo-run.txt`](evidence/auth-on/demo-run.txt) (17 of 17 ok).

1. Two QNX guests boot with the security policy enforced. On guest A, slm starts
   server-monitor, goose_guard and the relay; on guest B, the script starts goose_guard and
   the breaker. Each runs under its own uid and security type.
2. Both guards log the same key id: GOOSE authentication is on.
3. A fault is injected over MMS through the relay's test input (800 A against a 500 A pickup).
4. The relay trips after its set definite-time delay and sends the GOOSE trip; the breaker
   opens. A close is refused while the trip is active. After the fault clears, the operator
   closes the breaker over MMS (select, then operate).
5. A captured old trip frame is sent again. The guard on guest B drops it as a replay, and the
   breaker stays closed.
6. A forged trip with higher counters and no valid signature is sent. Guard B drops it; the
   breaker stays closed and the real relay is not locked out.
7. The relay is paused for longer than the message's time allowed to live: the breaker raises
   its lost-GOOSE alarm, and clears it when the relay resumes.
8. The relay is killed; slm starts it again within the time allowed to live.
9. A root process of type `intruder_t` is refused `/dev/bpf` and `/dev/goose`, and the relay's
   own uid cannot open `/dev/bpf`.
10. The guard on guest A is made to hang (a test-only request): server-monitor kills it, slm
    starts a new one, and the relay reconnects.
11. A second fault still opens the breaker through the guards.

The production images go further: no ssh, no login shell, and everything starts at boot.
`scripts/prod-test.sh` checks them from outside only ([`evidence/prod-test.txt`](evidence/prod-test.txt));
it also reboots guest B and checks that the guard loads its saved replay state.

## Where QNX is used

Each row names the QNX feature, the files and functions that use it, and the evidence file
that shows it working.

| QNX feature | Where | What it does here | Evidence |
|---|---|---|---|
| QNX build files (qcc) | [`cmake/qnx800-x86_64.cmake`](cmake/qnx800-x86_64.cmake), [`cmake/qnx800-aarch64le.cmake`](cmake/qnx800-aarch64le.cmake); patch [0001](patches/0001-cmake-add-QNX-platform.patch); [`scripts/build-libiec61850.sh`](scripts/build-libiec61850.sh), [`scripts/build-apps.sh`](scripts/build-apps.sh); recipe in the qnx-ports layout in [`upstream/qnx-ports/`](upstream/README.md) | build the library and the programs for QNX 8.0 x86_64 and aarch64le with qcc | [`qnx-build-summary.txt`](evidence/qnx-build-summary.txt), [`aarch64-build.txt`](evidence/aarch64-build.txt) |
| Resource manager | [`apps/goose-guard/goose_guard.c`](apps/goose-guard/goose_guard.c): `main()` (`dispatch_create`, `iofunc_func_init`, `secpol_resmgr_attach`), `ioWrite()`, `ioRead()`, `ioDevctl()` | goose_guard serves `/dev/goose`; the relay and breaker use it instead of raw Ethernet | [`secpol-test.txt`](evidence/secpol-test.txt), [`goose-top.txt`](evidence/goose-top.txt) |
| Security policy (secpol) | [`policy/secpol.txt`](policy/secpol.txt); [`scripts/build-image.sh`](scripts/build-image.sh) (`--secpol=secure`) | each program runs non-root with its own type; of the demo's programs only the guard may open `/dev/bpf` | [`secpol-test.txt`](evidence/secpol-test.txt), [`secpol-generated-a.txt`](evidence/secpol-generated-a.txt) |
| System Launch Manager (slm) | [`scripts/guest/slm-a.xml`](scripts/guest/slm-a.xml), [`slm-b.xml`](scripts/guest/slm-b.xml); [`scripts/image/post_start.custom`](scripts/image/post_start.custom) | starts the guard, waits for `/dev/goose`, starts the relay or breaker, restarts any of them that dies | [`supervise-test.txt`](evidence/supervise-test.txt), [`prod-console-a.txt`](evidence/prod-console-a.txt) |
| server-monitor | [`slm-a.xml`](scripts/guest/slm-a.xml), [`slm-b.xml`](scripts/guest/slm-b.xml) (first component); [`goose_guard.c`](apps/goose-guard/goose_guard.c) `ioUnblock()`; test hook [`apps/goose-guard/goose_hang.c`](apps/goose-guard/goose_hang.c) | kills a guard that leaves an unblock request unanswered for 500 ms (configured) | [`supervise-test.txt`](evidence/supervise-test.txt), [`server-monitor-secpolgen.txt`](evidence/server-monitor-secpolgen.txt) |
| Timer pulses and SCHED_FIFO | [`apps/relay/qnx_rt.c`](apps/relay/qnx_rt.c): `rt_timer_start()` (`timer_create` with a pulse), `rt_timer_wait()` (`MsgReceivePulse`), `rt_start_fifo_thread()` | the relay's protection loop and the breaker's supervision run in SCHED_FIFO 40 threads woken by a periodic timer | [`trip-priorities.txt`](evidence/trip-priorities.txt), [`relay-trip.txt`](evidence/relay-trip.txt) |
| Message passing, pulses and priority inheritance | [`goose_guard.c`](apps/goose-guard/goose_guard.c): dispatch channel without a fixed priority, `armBpf()` (`ionotify` pulse at a set priority, registered with `MsgRegisterEvent`); [`apps/goose-guard/hal_goosedev.c`](apps/goose-guard/hal_goosedev.c) `armTimeout()` (`TimerTimeout`) | the relay's trip `write()` is handled at the relay's priority; frames from the wire wake the guard at priority 40 | [`trip-priorities.txt`](evidence/trip-priorities.txt) |
| slog2 | [`apps/relay/qnx_rt.c`](apps/relay/qnx_rt.c) `rt_log_init()`, `rt_log()`; [`goose_guard.c`](apps/goose-guard/goose_guard.c) `glog()` | trips, alarms, refused frames and restarts are logged | [`relay-run-slog2.txt`](evidence/relay-run-slog2.txt), [`selfheal-slog2.txt`](evidence/selfheal-slog2.txt) |
| io-sock `/dev/bpf` (BPF HAL) | [`goose_guard.c`](apps/goose-guard/goose_guard.c) `openBpf()`; the library's BSD Ethernet HAL with patches [0005](patches/0005-hal-ethernet-bsd-cloning-bpf-and-nonblock.patch) and [0006](patches/0006-hal-ethernet-bsd-bpf-filter-accept-vlan-tagged.patch) | raw GOOSE frames in and out of vtnet1 | [`goose-bpf-probe.txt`](evidence/goose-bpf-probe.txt), [`goose-2guest-tshark.txt`](evidence/goose-2guest-tshark.txt) |
| mkqnximage | [`scripts/build-image.sh`](scripts/build-image.sh), [`scripts/image/post_start.custom`](scripts/image/post_start.custom) | builds the development image and the two production images | [`build-image.log`](evidence/build-image.log), [`x86-image-compare.txt`](evidence/x86-image-compare.txt) |
| qchecksec | [`scripts/hardening-check.sh`](scripts/hardening-check.sh) | checks RELRO, stack canaries, PIE and NX of the project's binaries | [`hardening.txt`](evidence/hardening.txt) |

## Evidence

Every result is pass/fail against configured thresholds. Files are in `evidence/`.

| Test | Result | Evidence |
|---|---|---|
| Upstream fetch, SHA-256 check, patches apply | pass | `fetch-upstream.log` |
| Library and the upstream examples cross-compile for QNX x86_64 | pass | `qnx-build-summary.txt` |
| Library self-test on QNX x86_64 (upstream examples) | 25/25 | `qnx-selftest.txt` |
| Same self-test on QNX aarch64le in qemu-system-aarch64 (TCG) | 25/25 | `arm-selftest.txt`, `arm-boot.txt` |
| Same self-test on Linux | 25/25 | `linux-selftest.txt` |
| Linux MMS client against the QNX MMS server, tshark decode | pass, 0 decode errors | `mms-demo-client.txt`, `mms-demo-tshark.txt` |
| GOOSE between two QNX guests | pass | `goose-2guest-sub.txt`, `goose-2guest-tshark.txt` |
| Relay trip opens the breaker over GOOSE | 19/19 | `relay-trip.txt` |
| Lost-GOOSE alarm | 7/7 | `goose-alarm.txt` |
| slm restarts a killed relay | 6/6 | `selfheal.txt` |
| Security policy and negative tests | 11/11 | `secpol-test.txt` |
| Supervision: killed programs and a hung guard on both guests | 44/44 | `supervise-test.txt` |
| Replay and hostile frames (authentication off) | 24/24 | `replay-after.txt` (before the fix: `replay-before.txt`) |
| GOOSE authentication: both modes, restarts and reboots | 90/90 | `auth-test.txt` |
| MMS access control | 15/15 | `access-test.txt` |
| Production images from outside only (authentication on), including a reboot | 33/33 | `prod-test.txt`, `prod-console-a.txt`, `prod-console-b.txt`, `prod-console-b-reboot.txt` |
| Demo, authentication off / on | 15/15, 17/17 | `demo-run.txt`, `auth-on/demo-run.txt` |
| Full run, tier 3, authentication off / on | 27/27, 28/28 | `test-all.txt`, `auth-on/test-all.txt` |
| goose_top view of the guard | 4/4 | `goose-top.txt` |
| Soak: 2 hours, authentication on, a trip cycle every minute and a planned kill or guard hang every 5 cycles | pass: 120/120 trip cycles, 16 kills and 8 hangs each followed by a restart, no unplanned restart, memory flat | `soak-test.txt` |
| Fuzzing: five upstream targets, ASan and UBSan | 0 crashes after patch 0008 | `fuzz-summary.txt` |
| Hardening (qchecksec, FORTIFY) | pass | `hardening.txt` |
| Static analysis (cppcheck, gcc and qcc -fanalyzer) | 0 errors or warnings after fixes; 4 style notes kept | `static-check.txt` |
| Secret scan (gitleaks, whole history) | no leaks | `secret-scan.txt` |

No measured times are published in this repository. The QNX non-commercial licence (v7,
clause 4.6(i)) does not allow publishing the results of a performance evaluation without
BlackBerry's approval, so the tests report pass/fail and `scripts/notime.py` removes clock
times from logs and captures ([`evidence/qnx-licence-check.txt`](evidence/qnx-licence-check.txt)).
Values such as the 20 ms relay delay or the 2000 ms time allowed to live are settings, not
measurements.

## Security

- **goose_guard as a GOOSE firewall.** It is the only program of the demo allowed to open
  `/dev/bpf` (the image's DHCP client keeps its default access). It sends only GOOSE frames to
  GOOSE multicast addresses, with an allowlist per uid, APPID and destination and a rate limit
  per uid. On receive it drops malformed frames and frames that do not move forward, and counts
  every drop.
- **Replay protection.** The guard and the breaker both accept a frame only if its counters
  move forward, with a rule for a publisher restart. Before this work a replayed trip opened
  the breaker ([`replay-before.txt`](evidence/replay-before.txt)); now it is dropped
  ([`replay-after.txt`](evidence/replay-after.txt)). The guard keeps its replay state over a
  guard restart (shared memory) and, with authentication on, over a reboot (a state file
  protected by an HMAC).
- **Optional GOOSE authentication** (`goose_guard -k`; on by default in the production images,
  off by default on the development image). The guard adds an HMAC-SHA256 value to every GOOSE
  frame it sends and drops received frames without a valid value. It follows the idea of the
  IEC 62351-6 extension; it does not comply with it. Its limits:
  1. One shared group key, so any key holder can sign any frame.
  2. No key rotation and no key server (IEC 62351-9 would add one).
  3. The key is protected by uid and file mode only; the QEMU guests have no hardware
     security chip.
  4. The layout is not confirmed against the paid standard, so other vendors' devices may not
     accept these frames.

  Also: after a reboot, frames of the very last state can be replayed until the publisher's
  next new frame, and a publisher whose clock goes back is refused until its time passes the
  last accepted one (recovery step in [`docs/GOOSE_AUTH.md`](docs/GOOSE_AUTH.md), section 8).
- **MMS access control.** An ACSE password on both MMS servers; relay settings and the test
  input are read-only unless the relay is in test mode; breaker control uses
  select-before-operate. The password crosses the network in clear text, because MMS over TLS
  was not built.
- **Threat model:** [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) lists 15 threats with the
  control, the IEC 62351 or IEC 62443 idea it maps to, and what is still open. No compliance
  with either standard is claimed.

## Bugs found in the library

| Patch | What | How I found it |
|---|---|---|
| [0007](patches/0007-goose-receiver-vlan-priority-and-id.patch) | `parseGooseMessage()` decodes the 802.1Q VLAN priority and VLAN ID wrongly. `buffer[bufPos + 2] & 0xF8 >> 5` is `& 7` by C operator precedence, so frames sent with priority 4 were reported as 0, and the VLAN ID mask dropped bit 11. | Reading the receive code to check whether upstream issue #603 applies to v1.6.2.1. |
| [0008](patches/0008-goose-receiver-reject-empty-apdu.patch) | A GOOSE frame whose Length field is 8 (empty APDU) passes the size check, and `parseGoosePayload()` reads one byte past the end of the frame. | The upstream fuzz target `fuzz_goose_subscriber` under ASan. The regression input is `tests/fuzz-regress/goose-empty-apdu.bin`. |

After patch 0007 the library reports the priority that is on the wire
([`goose-1guest.txt`](evidence/goose-1guest.txt): `vlanPrio: 4`). After patch 0008 the five
upstream fuzz targets run without a crash ([`fuzz-summary.txt`](evidence/fuzz-summary.txt)).

Other findings, not patched: the library calls destructors through a cast to
`void (*)(void*)`, which UBSan reports as undefined behaviour, and the upstream fuzz target
`fuzz_goose_subscriber.c` lacks a `return` ([`scripts/fuzz.sh`](scripts/fuzz.sh) works around
both). Patches 0002, 0004, 0005 and 0006 fix further upstream bugs found during the port
([`patches/README.md`](patches/README.md)).

## Limits

- The relay and breaker demo, the guard and the security policy run on x86_64 only. On ARM only
  the library self-test ran, under emulation; no real ARM hardware was used.
- No MMS over TLS; one shared MMS password and no per-user roles.
- GOOSE authentication has the four limits listed above and was not tested against another
  vendor's device.
- slm restarts programs that die, not programs that hang. server-monitor covers a hung guard
  only; a hung relay or breaker shows up only as the breaker's lost-GOOSE alarm. Nothing
  restarts slm.
- On the development image the root ssh login can still open `/dev/bpf` (it shares io-sock's
  channel). The production images have no login at all.
- The development-image tests run the relay in test mode, because they inject faults through
  its test input.
- No Sampled Values, SCL configuration or time synchronisation. Not tested in a substation,
  with real current inputs or with other IEC 61850 devices.

## How this was built

I, Syed Ayaan Abbas, built this project. The idea, the architecture, the choice of features, the security design and its limits, the testing approach and the rule that every claim is backed by a file in `evidence/` are my decisions, and I reviewed every change before it went into the repository. I used Claude Code (Anthropic) as my AI development tool for design work, coding and testing. The engineering decisions and their reasons are in [`docs/DECISIONS.md`](docs/DECISIONS.md).

## Licence

GPL-3.0, the same as libiec61850 ([`LICENSE`](LICENSE)). Third-party components, their
licences and trademark notices are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). The
QNX SDP is not included and is not redistributed; building the QNX parts needs your own
licence.

Upstream library: https://github.com/mz-automation/libiec61850

QNX and BlackBerry are trademarks of BlackBerry Limited. This project is independent: it is
not affiliated with, sponsored by or endorsed by BlackBerry, QNX, MZ Automation, the IEC or
the OpenSSL project.
