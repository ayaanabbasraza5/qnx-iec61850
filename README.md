# IEC 61850 GOOSE and MMS on QNX 8.0

This repository ports the open-source libiec61850 library (IEC 61850 GOOSE and MMS) to QNX 8.0
and runs a protection relay and circuit breaker demo on two QNX guests in QEMU. Of the demo's
programs only goose_guard, a dedicated QNX resource manager, may open `/dev/bpf`; the relay and
the breaker go through it.

Demonstration project, not certified for use in a real substation or any safety-related system.

[Project page](https://ayaanabbasraza5.github.io/qnx-iec61850/) |
[Web demo](https://ayaanabbasraza5.github.io/qnx-iec61850/demo/) |
[Codelab](https://ayaanabbasraza5.github.io/qnx-iec61850/codelab/) |
[Two-minute check](#verify-in-two-minutes)

![Architecture: two QNX guests; goose_guard owns /dev/bpf and serves /dev/goose to the relay and the breaker](docs/img/architecture.svg)

The diagram shows both guests under slm, as in the hardened images (called prod in the scripts)
and the supervision test. `scripts/demo.sh` starts guest B's guard and breaker from the script
instead.

## Why this matters

In an IEC 61850 substation the trip command is an Ethernet frame, and the base standard puts no
signature on it. Any program with raw Ethernet access can forge or replay a trip. On QNX 8.0 that
access can live in one dedicated process: every open, read and write reaches it as a message, the
security policy decides which process types may send it messages and which users may open its
device, and slm and server-monitor bring the process back if it dies, or hangs while a client
waits on it. This repository shows that pattern working with libiec61850, an open-source IEC
61850 library whose upstream build files have no QNX platform.

The pattern: one supervised QNX resource manager owns `/dev/bpf`, and the security policy
enforces it. The same pattern can apply to other protocols that run directly on Ethernet, such
as IEC 61850 Sampled Values; this project tested it with GOOSE only.

## Where QNX is used

Each row names the QNX feature, the files and functions that use it, and the evidence file
that shows it working.

| QNX feature | Where | What it does here | Evidence |
|---|---|---|---|
| QNX build files (qcc) | [`cmake/qnx800-x86_64.cmake`](cmake/qnx800-x86_64.cmake), [`cmake/qnx800-aarch64le.cmake`](cmake/qnx800-aarch64le.cmake); patch [0001](patches/0001-cmake-add-QNX-platform.patch); [`scripts/build-libiec61850.sh`](scripts/build-libiec61850.sh), [`scripts/build-apps.sh`](scripts/build-apps.sh) | build the library and the programs for QNX 8.0 x86_64 and aarch64le with qcc | [`qnx-build-summary.txt`](evidence/qnx-build-summary.txt), [`aarch64-build.txt`](evidence/aarch64-build.txt) |
| Resource manager | [`apps/goose-guard/goose_guard.c`](apps/goose-guard/goose_guard.c): `main()` (`dispatch_create`, `iofunc_func_init`, `secpol_resmgr_attach`), `ioWrite()`, `ioRead()`, `ioDevctl()` | goose_guard serves `/dev/goose`; the relay and breaker use it instead of raw Ethernet | [`secpol-test.txt`](evidence/secpol-test.txt), [`goose-top.txt`](evidence/goose-top.txt) |
| Security policy (secpol) | [`policy/secpol.txt`](policy/secpol.txt); [`scripts/build-image.sh`](scripts/build-image.sh) (`--secpol=secure`) | each program runs non-root with its own type; of the demo's programs only the guard may open `/dev/bpf` | [`secpol-test.txt`](evidence/secpol-test.txt), [`secpol-generated-a.txt`](evidence/secpol-generated-a.txt) |
| System Launch Manager (slm) | [`scripts/guest/slm-a.xml`](scripts/guest/slm-a.xml), [`slm-b.xml`](scripts/guest/slm-b.xml); [`scripts/image/post_start.custom`](scripts/image/post_start.custom) | starts the guard, waits for `/dev/goose`, starts the relay or breaker, restarts any of them that dies | [`supervise-test.txt`](evidence/supervise-test.txt), [`prod-console-a.txt`](evidence/prod-console-a.txt) |
| server-monitor | [`slm-a.xml`](scripts/guest/slm-a.xml), [`slm-b.xml`](scripts/guest/slm-b.xml) (first component); [`goose_guard.c`](apps/goose-guard/goose_guard.c) `ioUnblock()`; test hook [`apps/goose-guard/goose_hang.c`](apps/goose-guard/goose_hang.c) | kills a guard that leaves an unblock request unanswered for 500 ms (configured) | [`supervise-test.txt`](evidence/supervise-test.txt), [`server-monitor-secpolgen.txt`](evidence/server-monitor-secpolgen.txt) |
| Timer pulses and SCHED_FIFO | [`apps/relay/qnx_rt.c`](apps/relay/qnx_rt.c): `rt_timer_start()` (`timer_create` with a pulse), `rt_timer_wait()` (`MsgReceivePulse`), `rt_start_fifo_thread()` | the relay's protection loop and the breaker's supervision run in SCHED_FIFO 40 threads woken by a periodic timer | [`trip-priorities.txt`](evidence/trip-priorities.txt), [`relay-trip.txt`](evidence/relay-trip.txt) |
| Message passing, pulses and priority inheritance | [`goose_guard.c`](apps/goose-guard/goose_guard.c): dispatch channel without a fixed priority, `armBpf()` (`ionotify` pulse at a set priority, registered with `MsgRegisterEvent`); [`apps/goose-guard/hal_goosedev.c`](apps/goose-guard/hal_goosedev.c) `armTimeout()` (`TimerTimeout`) | the relay's trip `write()` is handled at the relay's priority; frames from the wire wake the guard at priority 40 | [`trip-priorities.txt`](evidence/trip-priorities.txt) |
| slog2 | [`apps/relay/qnx_rt.c`](apps/relay/qnx_rt.c) `rt_log_init()`, `rt_log()`; [`goose_guard.c`](apps/goose-guard/goose_guard.c) `glog()` | trips, alarms, refused frames and restarts are logged | [`relay-run-slog2.txt`](evidence/relay-run-slog2.txt), [`selfheal-slog2.txt`](evidence/selfheal-slog2.txt) |
| io-sock `/dev/bpf` (BPF HAL) | [`goose_guard.c`](apps/goose-guard/goose_guard.c) `openBpf()`; the library's BSD Ethernet HAL with patches [0005](patches/0005-hal-ethernet-bsd-cloning-bpf-and-nonblock.patch) and [0006](patches/0006-hal-ethernet-bsd-bpf-filter-accept-vlan-tagged.patch) | raw GOOSE frames in and out of vtnet1 | [`goose-bpf-probe.txt`](evidence/goose-bpf-probe.txt), [`goose-2guest-tshark.txt`](evidence/goose-2guest-tshark.txt) |
| mkqnximage | [`scripts/build-image.sh`](scripts/build-image.sh), [`scripts/image/post_start.custom`](scripts/image/post_start.custom) | builds the development image and the two hardened images | [`build-image.log`](evidence/build-image.log) |
| qchecksec | [`scripts/hardening-check.sh`](scripts/hardening-check.sh) | checks RELRO, stack canaries, PIE and NX of the project's binaries | [`hardening.txt`](evidence/hardening.txt) |

## Highlights

- **The port.** libiec61850 v1.6.2.1 builds for QNX 8.0 x86_64 and aarch64le with eight patches
  ([`patches/README.md`](patches/README.md)). The 25-check example test (upstream MMS examples,
  client against server) passes 25 of 25 on both.
- **Two bugs fixed in the library's GOOSE receiver**: a VLAN decoding error that is still
  present upstream and reported in upstream issue
  [#636](https://github.com/mz-automation/libiec61850/issues/636) (patch 0007), and a one-byte over-read in the v1.6.2.1 release, found by
  fuzzing (patch 0008). See [Bugs found in the library](#bugs-found-in-the-library).
- **Two full runs** of tier 3 (the builds and the tests on QNX in QEMU) passed every step, one
  with GOOSE authentication off and one with it on ([`test-all.txt`](evidence/test-all.txt),
  [`auth-on/test-all.txt`](evidence/auth-on/test-all.txt)).
- **A 2-hour soak test** passed 120 of 120 trip cycles, with 16 kills and 8 hangs recovered
  ([`soak-test.txt`](evidence/soak-test.txt)).
- **Hardened images with no login**: no ssh and no login shell, everything started at boot by
  slm, tested from outside only ([`prod-test.txt`](evidence/prod-test.txt)).

## See it working

- **In a browser:** the [web demo](https://ayaanabbasraza5.github.io/qnx-iec61850/demo/)
  replays the test runs step by step, each step with the evidence line behind it.
- **In two minutes, without the QNX SDP:** decode the committed network captures with tshark
  ([Verify in two minutes](#verify-in-two-minutes)).
- **On QNX 8.0:** the [codelab](https://ayaanabbasraza5.github.io/qnx-iec61850/codelab/)
  builds a small version of the guard step by step, and
  [Full build and run](#full-build-and-run) runs the builds, the tests and the demo.

Upstream: https://github.com/mz-automation/libiec61850 (v1.6.2.1, GPL-3.0-or-later). This
repository is not a fork: it downloads the upstream release by pinned URL and SHA-256 and applies
the patches in [`patches/`](patches/README.md).

## Verify in two minutes

No QNX SDP is needed, only git and tshark 4.6 or newer (the decodes here were made with 4.6.9;
tshark 4.2.2 stopped with assertion errors on these captures). The captures in `evidence/` were
taken on the GOOSE network between the two QNX guests.

Ubuntu 24.04's own tshark is 4.2, so on Ubuntu install 4.6 from the Wireshark stable PPA, as
the CI does:

```bash
sudo add-apt-repository -y ppa:wireshark-dev/stable
sudo apt-get update
sudo apt-get install -y tshark
```

Then:

```bash
git clone https://github.com/ayaanabbasraza5/qnx-iec61850
cd qnx-iec61850
scripts/decode-goose-pcap.sh evidence/relay-run.pcap | head -30
```

Frame 5 is the relay's trip: stNum goes from 1 to 2, sqNum starts again at 0, and the data
value turns `True`. The test run's own decode of the same frames is
[`evidence/relay-run-tshark.txt`](evidence/relay-run-tshark.txt).

A signed frame from the hardened images (authentication on) carries a 56-byte extension
after the GOOSE data:

```bash
tshark --disable-protocol prp -r evidence/prod.pcap -Y 'goose.stNum==2 && goose.sqNum==0' \
       -T fields -e goose.stNum -e goose.reserve1 -e vlan.trailer
```

`goose.reserve1` is `0x0038` (56, the extension length), and the trailer ends with the
HMAC-SHA256 value. The pass/fail tables of the last full runs are
[`evidence/test-all.txt`](evidence/test-all.txt) (authentication off on the development image)
and [`evidence/auth-on/test-all.txt`](evidence/auth-on/test-all.txt) (on).

All of tier 1 (host build of the patched library, the example test on Linux, unit tests, static
analysis, a short fuzz run, re-decoding every committed capture) is `scripts/test-all.sh 1`.
It needs cmake, gcc, clang, cppcheck, python3 and tshark, and takes longer than the two
commands above. The secret scan step runs only if gitleaks is installed: put the gitleaks
8.30.1 release binary in `~/qnx-work/bin/` or on your `PATH` (the download and its SHA-256
are in [`.github/workflows/ci.yml`](.github/workflows/ci.yml)). GitHub Actions runs tier 1 on
every push.

## Full build and run

| What | Version used |
|---|---|
| QNX SDP | QNX SDP 8.0, baseline `8.0.0.00141T202311271501L` (as `scripts/preflight.sh` prints it), with the target packages at the 8.0.6 level from QNX Software Center; qcc 12.2.0 |
| Target | QNX 8.0 x86_64 in QEMU 8.2 with KVM (TCG works but is slower); the 25-check example test also on QNX 8.0 aarch64le in qemu-system-aarch64 (TCG) |
| Toolchain | qcc, through `cmake/qnx800-x86_64.cmake` and `cmake/qnx800-aarch64le.cmake` |
| Host | Ubuntu 24.04 under WSL2; no root needed (QEMU user-mode and socket networking) |

The QNX SDP needs your own myQNX account and licence. Install it with QNX Software Center,
including the security policy and QEMU target packages. Nothing from the SDP is in this
repository.

```bash
scripts/preflight.sh                    # tool versions, SDP baseline, KVM or TCG, highest tier
scripts/test-all.sh 3                   # tiers 1 to 3, pass/fail table at the end
GOOSE_AUTH=1 scripts/demo.sh            # the demo with authentication on
```

| Tier | Needs | Runs |
|---|---|---|
| 1 | Linux host tools only | host build, 25-check example test on Linux, unit tests (ASan/UBSan), static analysis, secret scan, short fuzz run, capture re-decode, no-times check |
| 2 | tier 1 + QNX SDP | cross-builds for QNX x86_64 and aarch64le, hardening check with qchecksec |
| 3 | tier 2 + QEMU (KVM if possible) | QNX images, every QEMU test, the demo, the hardened images |

Tier 3 runs every build and test except the 2-hour soak, the ARM self-test and the goose_top
test, which have their own scripts (`scripts/soak-test.sh`, `scripts/arm-selftest.sh`,
`scripts/goose-top-test.sh`). The full fuzz run (`scripts/fuzz.sh`) and the first toolchain
check (`scripts/gate-test.sh`) are separate too; tier 1 runs a short fuzz run.

Tier 1 takes minutes. Tier 3 builds three images and boots the guests many times, so plan for
a long run. Scratch files (downloads, builds, images, keys) go to `~/qnx-work`, outside the
repository; set `QNX_WORK` to use another folder, and `QNX_SDP` if the SDP is not in
`~/qnx800`. `scripts/test-all.sh` lists the script behind each step.

## Use the port in your own QNX 8.0 project

```bash
scripts/fetch-upstream.sh               # download v1.6.2.1, check its SHA-256, apply patches/
scripts/build-libiec61850.sh qnx        # or qnx-aarch64le
```

The patched source ends up in `~/qnx-work/src/libiec61850-1.6.2.1` and the build in
`~/qnx-work/build/qnx` (`build/qnx-aarch64le` for ARM; `QNX_WORK` moves both). Nothing is
installed: the static libraries are `build/qnx/src/libiec61850.a` and `build/qnx/hal/libhal.a`
(a shared `libiec61850.so` is next to the first), and the headers stay in the source tree. Link
against them as [`apps/CMakeLists.txt`](apps/CMakeLists.txt) does:

```bash
source ~/qnx800/qnxsdp-env.sh
W=~/qnx-work; S=$W/src/libiec61850-1.6.2.1; B=$W/build/qnx
qcc -Vgcc_ntox86_64 -o myapp myapp.c \
    -I$B/config -I$S/src/common/inc -I$S/src/goose -I$S/src/sampled_values -I$S/src/r_session \
    -I$S/src/hal/inc -I$S/hal/inc -I$S/src/iec61850/inc -I$S/src/mms/inc -I$S/src/logging \
    $B/src/libiec61850.a $B/hal/libhal.a -lsocket -lm
```

For aarch64le use `-Vgcc_ntoaarch64le` and `build/qnx-aarch64le`. The library is built without
TLS, R-GOOSE, R-SMV and the SNTP client (see [`scripts/build-libiec61850.sh`](scripts/build-libiec61850.sh)).

## What the demo shows

A protection relay sees a fault and sends a GOOSE trip message over Ethernet, and the breaker
opens. MMS is the client/server side of the same standard, used to read values and send
commands.

`GOOSE_AUTH=1 scripts/demo.sh` prints 17 numbered lines (15 with authentication off, without the
key id line and the forged trip); the list below groups them into 11 items. The last runs are
[`evidence/auth-on/demo-run.txt`](evidence/auth-on/demo-run.txt) (17 of 17 ok) and
[`evidence/demo-run.txt`](evidence/demo-run.txt) (15 of 15 ok).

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

The hardened images go further: no ssh, no login shell, and everything starts at boot.
`scripts/prod-test.sh` checks them from outside only ([`evidence/prod-test.txt`](evidence/prod-test.txt));
it also reboots guest B and checks that the guard loads its saved replay state.

## Evidence

Every result is pass/fail against configured thresholds. Files are in `evidence/`.

| Test | Result | Evidence |
|---|---|---|
| Upstream fetch, SHA-256 check, patches apply | pass | `fetch-upstream.log` |
| Library and the upstream examples cross-compile for QNX x86_64 | pass | `qnx-build-summary.txt` |
| 25-check example test (upstream MMS examples, client against server) on QNX x86_64 | 25/25 | `qnx-selftest.txt` |
| Same test on QNX aarch64le in qemu-system-aarch64 (TCG) | 25/25 | `arm-selftest.txt`, `arm-boot.txt` |
| Same test on Linux | 25/25 | `linux-selftest.txt` |
| Linux MMS client against the QNX MMS server, tshark decode | pass, 0 decode errors | `mms-demo-client.txt`, `mms-demo-tshark.txt` |
| GOOSE between two QNX guests | pass | `goose-2guest-sub.txt`, `goose-2guest-tshark.txt` |
| Relay trip opens the breaker over GOOSE | 19/19 | `relay-trip.txt` |
| Lost-GOOSE alarm | 7/7 | `goose-alarm.txt` |
| slm restarts a killed relay | 6/6 | `selfheal.txt` |
| Security policy and negative tests | 11/11 | `secpol-test.txt` |
| Supervision: killed programs and a hung guard on both guests | 44/44 | `supervise-test.txt` |
| Replay and hostile frames (authentication off) | 24/24 | `replay-after.txt` (before the fix: `replay-before.txt`, a historical record; the programs from before the fix are not in the repository) |
| GOOSE authentication: both modes, restarts and reboots | 90/90 | `auth-test.txt` |
| MMS access control | 15/15 | `access-test.txt` |
| Hardened images from outside only (authentication on), including a reboot | 33/33 | `prod-test.txt`, `prod-console-a.txt`, `prod-console-b.txt`, `prod-console-b-reboot.txt` |
| Demo, authentication off / on | 15/15, 17/17 | `demo-run.txt`, `auth-on/demo-run.txt` |
| Full run, tier 3, authentication off / on | 27/27, 28/28 | `test-all.txt`, `auth-on/test-all.txt` |
| goose_top view of the guard | 4/4 | `goose-top.txt` |
| Soak: 2 hours, authentication on, a trip cycle every minute and a planned kill or guard hang every 5 cycles | pass: 120/120 trip cycles, 16 kills and 8 hangs each followed by a restart, no unplanned restart; memory figures are not published under the project's no-figures rule ([`docs/DECISIONS.md`](docs/DECISIONS.md), section 14), and the growth check in `scripts/soak-test.sh` passed | `soak-test.txt` |
| Fuzzing: five of the seven upstream targets, ASan and UBSan | 0 crashes after patch 0008 | `fuzz-summary.txt` |
| Hardening (qchecksec, FORTIFY) | pass | `hardening.txt` |
| Static analysis (cppcheck, gcc and qcc -fanalyzer) | 0 errors or warnings after fixes; 4 style notes kept | `static-check.txt` |
| Secret scan (gitleaks, whole history) | no leaks | `secret-scan.txt` |

Two records need a note: the soak's `sequenceErrors=2` and the commit count in the secret scan
are explained in [`docs/DECISIONS.md`](docs/DECISIONS.md), section 13. Why two fuzz targets
were not run is there too. [`evidence/README.md`](evidence/README.md) lists every evidence file.

This repository publishes no timing or benchmark figures.
The QNX licence this project was built under does not allow publishing performance results, so tests report pass or fail against configured settings.
The configured settings in the records include the 20 ms relay delay and the 2000 ms time
allowed to live.

## Security

- **goose_guard as a GOOSE firewall.** It is the only program of the demo allowed to open
  `/dev/bpf` (the image's DHCP client keeps its default access). It sends only GOOSE frames to
  GOOSE multicast addresses, with an allowlist per uid, APPID and destination and a rate limit
  per uid. On receive it drops malformed frames and frames that do not move forward, and counts
  every drop.
- **Replay protection.** The guard and the breaker both accept a frame only if its counters
  move forward, with a rule for a publisher restart. Before this work a replayed trip opened
  the breaker ([`replay-before.txt`](evidence/replay-before.txt), a historical record: the
  programs from before the fix are not in the repository); now it is dropped
  ([`replay-after.txt`](evidence/replay-after.txt)). The guard keeps its replay state over a
  guard restart (shared memory) and, with authentication on, over a reboot (a state file
  protected by an HMAC).
- **Optional GOOSE authentication** (`goose_guard -k`; on by default in the hardened images,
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
| [0007](patches/0007-goose-receiver-vlan-priority-and-id.patch) | `parseGooseMessage()` decodes the 802.1Q VLAN priority and VLAN ID wrongly. `buffer[bufPos + 2] & 0xF8 >> 5` is `& 7` by C operator precedence, so frames sent with priority 4 were reported as 0, and the VLAN ID mask dropped bit 11. The bug is still present on upstream's development branch (checked 14 December 2026) and is reported in upstream issue [#636](https://github.com/mz-automation/libiec61850/issues/636) (14 December 2026). | Reading the receive code to check whether upstream issue #603 applies to v1.6.2.1. |
| [0008](patches/0008-goose-receiver-reject-empty-apdu.patch) | In the v1.6.2.1 release, a GOOSE frame whose Length field is 8 (empty APDU) passes the size check, and `parseGoosePayload()` reads one byte past the end of the frame. Upstream had already fixed it on its development branch (commit fefa708, 27 July 2026), but the fix is not in the release. | Fuzzing here: the upstream fuzz target `fuzz_goose_subscriber` under ASan. The regression input is `tests/fuzz-regress/goose-empty-apdu.bin`. |

After patch 0007 the library reports the priority that is on the wire
([`goose-1guest.txt`](evidence/goose-1guest.txt): `vlanPrio: 4`). After patch 0008 the five
upstream fuzz targets that were run finish without a crash ([`fuzz-summary.txt`](evidence/fuzz-summary.txt)).

Other findings, not patched: the library calls destructors through a cast to
`void (*)(void*)`, which UBSan reports as undefined behaviour, and the upstream fuzz target
`fuzz_goose_subscriber.c` lacks a `return` ([`scripts/fuzz.sh`](scripts/fuzz.sh) works around
both). Patches 0002, 0004, 0005 and 0006 fix further upstream bugs that I hit during the port
([`patches/README.md`](patches/README.md)). Another developer found and fixed the BSD HAL
problems behind 0002, 0005 and 0006 (POLL_IN instead of POLLIN, the cloning `/dev/bpf` device
and non-blocking mode, the BPF filter for VLAN-tagged frames) independently. Those fixes were
public first, in [jenzylove/gridtrip](https://github.com/jenzylove/gridtrip) on 8 December 2026,
and were reported upstream in issue
[#634](https://github.com/mz-automation/libiec61850/issues/634) on 12 December 2026.

Patches 0007 and 0008 and the `ifa_addr` NULL check from patch 0005 are also offered to the QNX
ports project, as patches 0008 to 0010 in pull request
[qnx-ports/build-files#382](https://github.com/qnx-ports/build-files/pull/382). That pull request
builds on [#380](https://github.com/qnx-ports/build-files/pull/380), another developer's
libiec61850 port for QNX SDP 8.0, which already covers the other problems these patches fix.

## Limits

- The relay and breaker demo, the guard and the security policy run on x86_64 only. On ARM only
  the 25-check example test ran, under emulation; no real ARM hardware was used.
- No MMS over TLS; one shared MMS password and no per-user roles.
- GOOSE authentication has the four limits listed above and was not tested against another
  vendor's device. With it on, a flood of well-formed frames on the relay's own APPID uses up
  the real relay's receive tokens.
- slm restarts programs that die, not programs that hang. server-monitor covers a hung guard
  only; a hung relay or breaker shows up only as the breaker's lost-GOOSE alarm. Nothing
  restarts slm.
- On the development image the root ssh login can still open `/dev/bpf` (it shares io-sock's
  channel). The hardened images have no login at all.
- The development-image tests run the relay in test mode, because they inject faults through
  its test input.
- The data model is a demo model and was not checked against IEC 61850-7-4.
- No Sampled Values, SCL configuration or time synchronisation. Not tested in a substation,
  with real current inputs or with other IEC 61850 devices.

## How this was built

Built by Syed Ayaan Abbas. The idea and the direction of this project are mine: porting libiec61850 to QNX 8.0, putting raw Ethernet behind one supervised resource manager, the security policy, GOOSE authentication, and backing every claim with a record. The development (code, scripts, tests and documentation) was done with Claude Code (Anthropic). AI stays out of the running system on purpose: the relay, the breaker and the guard are plain, deterministic C, so every trip decision can be read, tested and traced to evidence. The reasons behind the engineering decisions are in [docs/DECISIONS.md](docs/DECISIONS.md).

## Licence

GPL-3.0-or-later, the same as libiec61850 ([`LICENSE`](LICENSE)). Third-party components, their
licences and trademark notices are in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). The
QNX SDP is not included and is not redistributed; building the QNX parts needs your own
licence.

Upstream library: https://github.com/mz-automation/libiec61850

QNX and BlackBerry are trademarks of BlackBerry Limited. This project is independent: it is
not affiliated with, sponsored by or endorsed by BlackBerry, QNX, MZ Automation, the IEC or
the OpenSSL project.
