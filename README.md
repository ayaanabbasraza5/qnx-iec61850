# qnx-iec61850: IEC 61850 GOOSE and MMS on QNX 8.0

A port of the open-source libiec61850 library to QNX 8.0, with a small protection relay and
circuit breaker demo that runs on two QNX guests in QEMU.

**Demonstration only. Not for use in a real substation or any safety-related system.**

IEC 61850 is the standard substations use to protect their equipment: a protection relay sees
a fault and sends a GOOSE trip message over Ethernet, and the breaker opens. MMS is the
client/server side of the same standard, used to read values and send commands. Before this
port, libiec61850 had no QNX build (patch 0001 adds the platform), and we know of no other
open-source IEC 61850 stack for QNX 8.0. This repository adds the port, the fixes it needed,
and a demo that uses QNX's own tools to keep raw Ethernet access inside one small, supervised
program.

QNX Global Hackathon 2026, category Open-Source Contribution & Ports. Upstream:
https://github.com/mz-automation/libiec61850 (v1.6.2.1, GPL-3.0). This repository is not a fork:
it downloads the upstream release by pinned URL and SHA-256 and applies the patches in
[`patches/`](patches/README.md).

![Architecture: two QNX guests; goose_guard owns /dev/bpf and serves /dev/goose to the relay and the breaker](docs/img/architecture.svg)

## Verify in two minutes

No QNX SDK is needed, only git and tshark 4.6 or newer (older versions cannot decode the GOOSE
data values). The captures in `evidence/` were recorded on the GOOSE network between the two
QNX guests.

```bash
git clone https://github.com/ayaanabbasraza5/qnx-iec61850
cd qnx-iec61850
scripts/decode-goose-pcap.sh evidence/relay-run.pcap | head -30
```

Frame 5 is the relay's trip: stNum goes from 1 to 2, sqNum starts again at 0, and the data
value turns `True`. The same table is committed in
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
including the security policy and QEMU target packages. Nothing from the SDK is in this
repository.

```bash
scripts/preflight.sh                    # tool versions, SDP baseline, KVM or TCG, highest tier
scripts/test-all.sh 3                   # every build and test, pass/fail table at the end
GOOSE_AUTH=1 scripts/demo.sh            # the demo story with authentication on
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

| QNX feature | Where | What it does here | Evidence |
|---|---|---|---|
| Resource manager | `apps/goose-guard/goose_guard.c`: `main()` (`dispatch_create`, `iofunc_func_init`, `secpol_resmgr_attach`), `ioWrite()`, `ioRead()`, `ioDevctl()` | goose_guard serves `/dev/goose`; the relay and breaker use it instead of raw Ethernet | [`secpol-test.txt`](evidence/secpol-test.txt), [`goose-top.txt`](evidence/goose-top.txt) |
| Security policy (secpol) | `policy/secpol.txt`; `scripts/build-image.sh` (`--secpol=secure`) | each program runs non-root with its own type; only the guard's type may open `/dev/bpf` | [`secpol-test.txt`](evidence/secpol-test.txt), [`secpol-generated-a.txt`](evidence/secpol-generated-a.txt) |
| System Launch Manager (slm) | `scripts/guest/slm-a.xml`, `slm-b.xml`; `scripts/image/post_start.custom` | starts the guard, waits for `/dev/goose`, starts the relay or breaker, restarts any of them that dies | [`supervise-test.txt`](evidence/supervise-test.txt), [`prod-console-a.txt`](evidence/prod-console-a.txt) |
| server-monitor | `slm-a.xml`, `slm-b.xml` (first component); `goose_guard.c` `ioUnblock()`; test hook `apps/goose-guard/goose_hang.c` | kills a guard that leaves an unblock request unanswered for 500 ms (configured) | [`supervise-test.txt`](evidence/supervise-test.txt), [`server-monitor-secpolgen.txt`](evidence/server-monitor-secpolgen.txt) |
| Timer pulses and SCHED_FIFO | `apps/relay/qnx_rt.c`: `rt_timer_start()` (`timer_create` with a pulse), `rt_timer_wait()` (`MsgReceivePulse`), `rt_start_fifo_thread()` | the relay's protection loop and the breaker's supervision run in SCHED_FIFO 40 threads woken by a periodic timer | [`trip-priorities.txt`](evidence/trip-priorities.txt), [`relay-trip.txt`](evidence/relay-trip.txt) |
| Message passing and priority inheritance | `goose_guard.c`: dispatch channel without a fixed priority, `armBpf()` (`ionotify` pulse at a set priority, registered with `MsgRegisterEvent`); `apps/goose-guard/hal_goosedev.c` `armTimeout()` (`TimerTimeout`) | the relay's trip `write()` is handled at the relay's priority; frames from the wire wake the guard at priority 40 | [`trip-priorities.txt`](evidence/trip-priorities.txt) |
| slog2 | `apps/relay/qnx_rt.c` `rt_log_init()`, `rt_log()`; `goose_guard.c` `glog()` | trips, alarms, refused frames and restarts are logged | [`relay-run-slog2.txt`](evidence/relay-run-slog2.txt), [`selfheal-slog2.txt`](evidence/selfheal-slog2.txt) |
| io-sock `/dev/bpf` | `goose_guard.c` `openBpf()`; library HAL patches 0005 and 0006 | raw GOOSE frames in and out of vtnet1 | [`goose-bpf-probe.txt`](evidence/goose-bpf-probe.txt), [`goose-2guest-tshark.txt`](evidence/goose-2guest-tshark.txt) |
| mkqnximage | `scripts/build-image.sh`, `scripts/image/post_start.custom` | builds the development image and the two production images | [`build-image.log`](evidence/build-image.log), [`x86-image-compare.txt`](evidence/x86-image-compare.txt) |
| qchecksec | `scripts/hardening-check.sh` | checks RELRO, stack canaries, PIE and NX of our binaries | [`hardening.txt`](evidence/hardening.txt) |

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
| Soak: 2 hours of trip cycles, a planned kill every 5 cycles | pass (re-scored, see below) | `soak-test.txt` |
| Fuzzing: five upstream targets, ASan and UBSan | 0 crashes after patch 0008 | `fuzz-summary.txt` |
| Hardening (qchecksec, FORTIFY) | pass | `hardening.txt` |
| Static analysis (cppcheck, gcc and qcc -fanalyzer) | 0 errors or warnings after fixes; 4 style notes kept | `static-check.txt` |
| Secret scan (gitleaks, whole history) | no leaks | `secret-scan.txt` |

The soak result is the first 2-hour run, scored again after its alarm rule was corrected; no
data was measured again (see the note at the top of the file). A fresh run with the corrected
script is still to be done.

No measured times are published in this repository. The QNX non-commercial licence (v7,
clause 4.6(i)) does not allow publishing the results of a performance evaluation without
BlackBerry's approval, so the tests report pass/fail and `scripts/notime.py` removes clock
times from logs and captures ([`evidence/qnx-licence-check.txt`](evidence/qnx-licence-check.txt)).
Values such as the 20 ms relay delay or the 2000 ms time allowed to live are settings, not
measurements.

## Security

- **goose_guard as a GOOSE firewall.** It is the only program allowed to open `/dev/bpf`. It
  sends only GOOSE frames to GOOSE multicast addresses, with an allowlist per uid, APPID and
  destination and a rate limit per uid. On receive it drops malformed frames and frames that
  do not move forward, and counts every drop.
- **Replay protection.** The guard and the breaker both accept a frame only if its counters
  move forward, with a rule for a publisher restart. Before this work a replayed trip opened
  the breaker ([`replay-before.txt`](evidence/replay-before.txt)); now it is dropped
  ([`replay-after.txt`](evidence/replay-after.txt)). The guard keeps its replay state over a
  guard restart (shared memory) and, with signing on, over a reboot (a state file protected by
  an HMAC).
- **Optional GOOSE signing** (`goose_guard -k`; on by default in the production images, off by
  default on the development image). The guard adds an HMAC-SHA256 value to every GOOSE frame
  it sends and drops received frames without a valid value. It follows the idea of the IEC
  62351-6 extension; it does not comply with it. Its limits:
  1. One shared group key, so any key holder can sign any frame.
  2. No key rotation and no key server (IEC 62351-9 would add one).
  3. The key is protected by uid and file mode only; the QEMU guests have no hardware
     security chip.
  4. The layout is not confirmed against the paid standard, so other vendors' devices may not
     accept our frames.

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

## Bugs we found in the library

| Patch | What | How we found it |
|---|---|---|
| [0007](patches/0007-goose-receiver-vlan-priority-and-id.patch) | `parseGooseMessage()` decodes the 802.1Q VLAN priority and VLAN ID wrongly. `buffer[bufPos + 2] & 0xF8 >> 5` is `& 7` by C operator precedence, so frames sent with priority 4 were reported as 0, and the VLAN ID mask dropped bit 11. | Reading the receive code while checking a reviewer's claim about upstream issue #603. |
| [0008](patches/0008-goose-receiver-reject-empty-apdu.patch) | A GOOSE frame whose Length field is 8 (empty APDU) passes the size check, and `parseGoosePayload()` reads one byte past the end of the frame. | The upstream fuzz target `fuzz_goose_subscriber` under ASan. The regression input is `tests/fuzz-regress/goose-empty-apdu.bin`. |

Other findings, not patched: the library calls destructors through a cast to
`void (*)(void*)`, which UBSan reports as undefined behaviour; LeakSanitizer once reported a
1-byte leak that we could not reproduce; and the upstream fuzz target `fuzz_goose_subscriber.c`
lacks a `return`. Patches 0002, 0004, 0005 and 0006 fix further upstream bugs found during the
port ([`patches/README.md`](patches/README.md)). Reporting status: report to the maintainers
pending.

## Limits

- The relay and breaker demo, the guard and the security policy run on x86_64 only. On ARM only
  the library self-test ran, under emulation; no real ARM hardware was used.
- No MMS over TLS; one shared MMS password and no per-user roles.
- GOOSE signing has the four limits listed above and was not tested against another vendor's
  device.
- slm restarts programs that die, not programs that hang. server-monitor covers a hung guard
  only; a hung relay or breaker shows up only as the breaker's lost-GOOSE alarm. Nothing
  restarts slm.
- On the development image the root ssh login can still open `/dev/bpf` (it shares io-sock's
  channel). The production images have no login at all.
- The development-image tests run the relay in test mode, because they inject faults through
  its test input.
- The soak result is re-scored, not a fresh run.
- No Sampled Values, SCL configuration or time synchronisation. Not tested in a substation,
  with real current inputs or with other IEC 61850 devices.

## How this was built

The idea, the direction and the review of every stage were mine (Syed Ayaan Abbas). Claude
Code (Anthropic) wrote and tested the code under my direction, with Claude Opus 5.5 for most of
the work and Claude Fable 5.2 for design reviews. Gemini was used for independent research and
review. The loop for each stage: I set the goal and the rules (for example no measured times,
no compliance claims, every claim backed by a file in `evidence/`), Claude Code built and
tested it, a separate review read the result without the builder's notes, and its findings
were fixed and tested again before the next stage. Decisions and their reasons are in
[`docs/DECISIONS.md`](docs/DECISIONS.md).

## Licence

GPL-3.0, the same as libiec61850 ([`LICENSE`](LICENSE)). Third-party components and their
licences are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). The QNX SDK is not included
and is not redistributed; building the QNX parts needs your own licence.

Upstream library: https://github.com/mz-automation/libiec61850

QNX ports pull request: (link to be added)

QNX is a trademark of BlackBerry Limited. This project is not affiliated with QNX, BlackBerry
or MZ Automation.
