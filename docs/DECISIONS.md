[Project page](https://ayaanabbasraza5.github.io/qnx-iec61850/) | [Source on GitHub](https://github.com/ayaanabbasraza5/qnx-iec61850)

# Decisions

Engineering decisions of this project and the reasons for them, grouped by topic.

## 1. Platform and test setup

- Target: QNX SDP 8.0, x86_64. The SDP baseline is 8.0.0.00141T202311271501L, and its target
  packages are at the 8.0.6 level from QNX Software Center (server-monitor, for example, is build
  8.0.6031). Guests run in QEMU 8.2 with KVM on a WSL2 host;
  [`scripts/preflight.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/preflight.sh) reports the exact SDP baseline and whether KVM or the TCG fallback is used.
- The image is built with mkqnximage, but QEMU is started by the project's own script
  ([`scripts/start-qemu.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/start-qemu.sh)): the stock runimage uses a bridge that needs root.
- The management NIC uses QEMU user-mode networking with port forwarding (host 2222 to guest 22,
  host 10102 to guest 102), so no root and no bridge are needed.
- GOOSE runs between two QNX guests on a QEMU socket network
  (`-netdev socket,mcast=230.0.0.1:12345,localaddr=127.0.0.1`): guest A is the protection relay
  and publisher, guest B the breaker and subscriber. No root is needed and more guests can join.
  Guest B boots the same kernel image from a copy of guest A's disk.
- Frames are captured with QEMU filter-dump into pcap files and decoded on the host with tshark
  4.6.9 (one script, [`scripts/decode-goose-pcap.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/decode-goose-pcap.sh); [`scripts/redecode-pcaps.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/redecode-pcaps.sh) decodes the
  committed captures again without new test runs). The MMS capture keeps only tcp/102.
- The committed GOOSE capture is the one of guest B's NIC (what the subscriber received).
  filter-dump on guest A records every frame twice, because the host multicast socket loops A's own
  frames back to A.
- QEMU 8.2 adds a parentCID line to the mkqnximage `disk-qemu.vmdk` descriptor on every boot; after
  many boots the 512-byte descriptor lost its extent line and the guest could not mount its
  partitions. `start-qemu.sh` opens the raw `disk-qemu` file with `format=raw` instead.
- [`scripts/build-image.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/build-image.sh) always passes `--build` to mkqnximage, so a changed policy file goes
  into the image.

## 2. Upstream and repository

- The repository is not a fork. [`scripts/fetch-upstream.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/fetch-upstream.sh) downloads libiec61850 v1.6.2.1 by
  pinned URL and SHA-256 and applies the patches. If the tarball checksum fails it falls back to a
  shallow clone of the tag and accepts it only at commit 6e7a603c (the clone gives the same patched
  tree).
- Only the project's patches, build files, programs, tests, scripts and evidence are committed. No QNX SDP
  file, image, binary, licence file or key is in the repository.
- Licence GPL-3.0-or-later, the same as the library. [`LICENSE`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/LICENSE) is the GPLv3 text,
  byte-identical to the GitHub template, so GitHub shows GPL-3.0. Third-party components are
  listed in [`THIRD_PARTY_NOTICES.md`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/THIRD_PARTY_NOTICES.md).

## 3. Build

- The library is built with its own CMake files and the project's toolchain files
  ([`cmake/qnx800-x86_64.cmake`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/cmake/qnx800-x86_64.cmake), [`cmake/qnx800-aarch64le.cmake`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/cmake/qnx800-aarch64le.cmake); qcc with gcc_ntox86_64 or
  gcc_ntoaarch64le).
- On QNX the HAL uses the upstream BSD sources (sockets, BPF Ethernet, pthreads) and the Linux file
  provider, instead of a new QNX-specific HAL. Patches 0001 and 0003 select and adapt them.
- Off: TLS (mbedTLS is not fetched, so CONFIG_MMS_SUPPORT_TLS stays off), R-GOOSE, R-SMV and the
  SNTP client. They need mbedTLS or are outside the scope of the demo.
- The release tarball has no unit tests, so the upstream examples serve as the library test
  ([`scripts/guest/selftest.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/guest/selftest.sh), 25 checks), on QNX and on Linux against the same patched library.
- The programs are built for QNX with `-D_FORTIFY_SOURCE=2`, `-Wformat -Werror=format-security`
  and `-frecord-gcc-switches`, on top of the qcc defaults (full RELRO, stack canary, PIE, NX).

## 4. Patches

The full table is in [`patches/README.md`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/patches/README.md).

- **0001** adds QNX as a CMake platform: the BSD HAL, `socket` and `m` instead of `pthread` and
  `rt`. It tests `CMAKE_SYSTEM_NAME STREQUAL "QNX"`: the toolchain file of the qnx-ports build files
  (github.com/qnx-ports/build-files) sets the CMake variable `QNX` to TRUE, so with it
  `MATCHES "QNX"` was read as a variable, the test failed and the Linux HAL was picked. With the project's toolchain the library is byte-identical with either form.
- **0002** replaces `POLL_IN` with `POLLIN` in the BSD socket HAL. `POLL_IN` is a SIGPOLL code that
  equals `POLLIN` only by chance on Linux and FreeBSD and is not defined on QNX.
- **0003** uses `fstatat(dirfd())` in the file provider, because QNX `struct dirent` has no
  `d_type`.
- **0004** fixes two upstream examples that pass NULL to `printf("%s")`, which is undefined
  behaviour in C. glibc prints "(null)"; on QNX the two example servers stopped with SIGSEGV in
  the first tests ([`evidence/printf-null-example.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/printf-null-example.txt)).
- **0005** makes the BSD Ethernet HAL open the cloning `/dev/bpf` first (QNX io-sock provides it),
  set `O_NONBLOCK` correctly and check `ifa_addr` before use.
- **0006** lets the BPF filter accept 802.1Q-tagged frames. GOOSE is normally tagged and the old
  filter dropped every tagged frame. The fix applies to every BSD.
- **0007** fixes the 802.1Q TCI decoding in `parseGooseMessage()`: `buffer[bufPos + 2] & 0xF8 >> 5`
  is `& 7` by C precedence, and the VLAN ID mask dropped bit 11. goose_observer had shown VLAN
  priority 0 for frames sent with 4. Found while checking whether upstream issue #603 applies to
  v1.6.2.1. It does not: #603 is about v1.6.2 refusing frames of exactly their declared size, and
  v1.6.2.1 has the right comparison again. The bug is still present on upstream's development
  branch (checked 14 December 2026) and is reported in upstream issue #636.
- **0008** makes `parseGooseMessage()` refuse a GOOSE Length of 8 (empty APDU). In the v1.6.2.1
  release such a frame passed the size check and `parseGoosePayload()` read one byte past its end.
  Fuzzing found it here, with the upstream fuzz target under ASan; upstream had already fixed it on its development branch (commit fefa708, 27 July 2026), but the fix is not in the release. The fix keeps
  frames of exactly their declared size. Regression input:
  [`tests/fuzz-regress/goose-empty-apdu.bin`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/tests/fuzz-regress/goose-empty-apdu.bin).
- Patches 0002, 0004, 0005, 0006, 0007 and 0008 fix upstream bugs.

## 5. Relay and breaker

- The data model is built in code with the dynamic model API (no SCL file).
- The fault is injected by an MMS write to `QNXRelayA/GGIO1.SimA.setMag.f`, a virtual
  secondary-injection test input, because SP data is writable without a control model.
- The relay's trip is non-latching (it clears when the current falls to or below the threshold).
  The breaker latches open and is closed by an MMS control on `XCBR1.Pos`.
- The breaker refuses a close while the last GOOSE message says trip = true. The refusal is in the
  perform-check handler, because for direct control the operate handler runs after the client
  already has its answer.
- The relay's protection loop runs in one SCHED_FIFO thread at priority 40 that waits in
  `MsgReceivePulse()` for pulses from a periodic CLOCK_MONOTONIC timer (5 ms period, configured).
  The MMS server keeps the library's own threads at the default priority.
- Trip path order: the relay sends the GOOSE frame first, then updates the MMS data model, then
  logs.
- The breaker receives GOOSE with the library's threadless receiver
  (`GooseReceiver_startThreadless` and `GooseReceiver_tick`) in its own SCHED_FIFO 40 thread, so
  the trip is handled at the same priority as the relay's protection thread, not in a library
  thread at the default priority. It opens first and logs after.
- After a state change the relay repeats the message with the interval doubling from 10 ms up to
  the 1000 ms heartbeat. This follows the IEC 61850-8-1 idea of fast repeats; the standard leaves
  the series to the implementation. These are configured values.
- `mlockall()` is called in all three programs. On QNX 8.0 all process memory is locked anyway, but
  the call needs the `mem_lock` ability, which the policy grants.
- relay and breaker block SIGINT and SIGTERM in all threads and wait for them with `sigwait()` in
  main. With `pause()` the signal could go to a library thread blocked in `poll()`.

## 6. GOOSE supervision

- The breaker's SCHED_FIFO thread checks every 10 ms (configured) whether a valid message arrived
  within the time allowed to live (TAL, 2 x heartbeat, 2000 ms). If not, it raises a lost-GOOSE
  alarm in slog2 and in the LGOS logical node.
- LGOS1 carries `St`, `LastStNum` and the counter `AlmCnt`, plus `NdsCom`, `SimSt` and
  `ConfRevNum` for the input checks (section 11). `LastStNum` and `AlmCnt` are project-specific
  names, not from IEC 61850-7-4. The text of IEC 61850-7-4 was not available, so the other three
  were not checked against it.
- A restarted relay starts again at stNum 1, sqNum 0. The library marks such a message invalid when
  the last one also had stNum 1. The breaker accepts it as a publisher restart only if the header
  time t is newer than in the last message, so a replayed old frame is still refused.

## 7. goose_guard

- Raw Ethernet access is moved into `goose_guard`, a single-threaded QNX resource manager that
  serves `/dev/goose` (`resmgr_attach`, iofunc, devctl). It is the only program of the demo that
  opens `/dev/bpf`. Relay and breaker link [`apps/goose-guard/hal_goosedev.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/apps/goose-guard/hal_goosedev.c) instead of the library's BPF
  HAL, so the library code is unchanged and their binaries contain no BPF code. The guard runs on
  both guests.
- The guard accepts only GOOSE frames to `01:0C:CD:01:xx:xx` and writes its own MAC as the source.
- Priorities: a server thread that receives a message runs at the sender's priority unless the
  channel has `_NTO_CHF_FIXED_PRIORITY`, which the guard's channel does not set, so the relay's trip `write()` is
  handled at 40. For BPF input the guard arms io-sock itself with `ionotify()` and a pulse at an
  explicit priority (`-P`, default 40, registered with `MsgRegisterEvent`), so the priority of
  the input pulse is set by the guard itself. Its thread starts at SCHED_FIFO 40. io-sock's
  own receive path runs at io-sock's priority, which the project does not set.
- The `/dev/goose` HAL reopens the device on EBADF, ESRCH, ENXIO, ENODEV, EPIPE, ENOTCONN or
  POLLERR/HUP/NVAL, retries a send once and logs "reopened /dev/goose", so relay and breaker keep
  running through a guard restart.
- Write side: an allowlist (`-W uid:appid:mac`, up to 8 rules; the writer's uid is its effective
  uid at open, from `ConnectClientInfo`); refused writes get EACCES. A token-bucket rate limit per
  uid (`-r`, default 200 frames/s); excess gets EAGAIN.
- Receive side: the guard drops frames that its bounds-checked header parser (`goose_hdr.c`)
  cannot read and frames that do not move forward per APPID (the replay rule of section 12) before
  it hands a frame to any reader. Every drop is counted.
- `goose_top` shows, per APPID, the last stNum and sqNum, the TAL, whether the last frame is within
  its TAL ("yes" or "NO", no age is shown) and the passed and dropped counts, from the devctl
  `DCMD_GOOSE_GET_APPIDS`.

## 8. Security policy

- [`policy/secpol.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/policy/secpol.txt) was made the documented way: the image built with `--secpol=open`, the whole
  demo run on both guests with each program under its own type and uid, rules taken from
  `/dev/secpolgenerate/policy` (raw output in `evidence/secpol-generated-{a,b}.txt`), then hand
  edits marked ADDED. The images are built with `--secpol=secure --policy=policy/secpol.txt`, and
  every test runs on that policy.
- Programs run without root, each with its own type and numeric uid (not in `/etc/passwd`): guard
  1101, relay 1102, breaker 1103, server-monitor 1104, group 1100.
- Access to `/dev/bpf` and `/dev/goose` is set by `mount_point` rules (io-sock and the guard attach
  with `secpol_resmgr_attach`): `/dev/bpf` read-write for uid 38 (image default) and 1101 only,
  `/dev/goose` write for 1102 and read for 1103.
- A root process is kept away from `/dev/bpf` through `channel_connect`: `intruder_t` has no channel
  to io-sock or the guard and is refused even as uid 0. The root ssh login of the development image
  (`user_root_t`) can still open `/dev/bpf`: it needs io-sock for ssh, io-sock serves `/dev/bpf` on
  the same channel, the policy offers no separate channel type for that path, and root passes
  the ACL. The hardened images (called prod in the scripts) have no login.
- `user_root_t` holds `network/privport`, because the library tests start upstream example servers
  on port 102 from the root login.

## 9. slm and server-monitor

- Restarts are done by the QNX System Launch Manager (slm) from the SDP. It needs no code of the project's own
  and logs each death and restart to slog2. A custom supervisor based on death notification would
  need code and tests of its own.
- Making slm start at boot needed four fixes: `slm_t` needed `channel_connect:goose_guard_t` for
  `waitfor /dev/goose`; libexpat.so.2 goes into the IFS, so that slm can load it when the
  boot script starts it under its own type; `slm_t`, `goose_guard_t`, `relay_t` and `breaker_t` need
  `channel_connect:devb_t` for the configuration and log files at boot; and mkqnximage sets
  directory permissions with `dperms=`, not `perms=`.
- slm restarts a program that dies, not one that hangs. For the guard, QNX server-monitor is
  started by slm as its first component (`server-monitor -f -v 500 goose_guard SIGKILL`, uid 1104,
  type `server_monitor_t`). The kernel tells it when the guard leaves an unblock request
  unanswered; after 500 ms (configured) it kills the guard and slm starts a new one.
- server-monitor hears only of clients that are REPLY-blocked on the guard and ask to unblock. So
  the `/dev/goose` HAL sets a kernel timeout (`TimerTimeout`, send and reply, 200 ms, configured)
  on every `write()` and `read()`. A message the guard does not receive in time fails with
  ETIMEDOUT and that frame is lost; the relay's repeats send the state again. `poll()` has no such
  timeout. The guard's channel has `_NTO_CHF_UNBLOCK` from `dispatch_create()`.
- `server_monitor_t` needs `server_monitor`, `signal:0,9`, `xprocess_query` for the demo uids,
  `prot_exec`, `map_fixed` and `channel_connect:slogger_t`. `signal:0` was found with
  secpolgenerate: server-monitor checks that the server exists before it acts and otherwise does
  nothing ([`evidence/server-monitor-secpolgen.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/server-monitor-secpolgen.txt)).
- A test-only devctl makes the guard hang (`goose_guard -H`, `DCMD_GOOSE_TEST_HANG`); without `-H`
  it is refused with EPERM. Only the development-image tests use it, and `build-image.sh` refuses a
  hardened configuration that has it.
- Limits: server-monitor watches only the guard; a hung relay or breaker is found only by the
  breaker's lost-GOOSE alarm; nothing restarts slm.

## 10. Images

- One script builds three images (`scripts/build-image.sh dev | prod-a | prod-b`).
- Development image: root is the only user, its password is random and not stored, and ssh takes
  keys only. The tests use this image.
- Hardened images: sshd, qconn, gdbserver and the console shells are removed from the start-up
  script. At boot slm starts server-monitor and goose_guard, waits for `/dev/goose`, then starts
  the relay or the breaker. A boot-time self-check (`net_probe`) prints its results on the serial
  console. The hardened images are tested from outside only: console, MMS and the GOOSE network.
- The ssh key, the MMS password and the GOOSE key are made at build or test time in the work
  folder and never committed.

## 11. GOOSE input checks and MMS access control

- The breaker refuses and logs a GOOSE message with ndsCom set (this also raises the lost-GOOSE
  alarm at once), a confRev other than 1, a data set reference other than
  `QNXRelayA/LLN0$dsTrip`, the simulation flag set while the breaker is not in test mode, or data
  set members of the wrong number or type.
- Relay test mode: `LLN0.Mod` is a direct control (1 on, 3 test; `Beh` follows). Outside test mode
  writes to the settings and to the SimA test input are refused with access-denied and logged;
  leaving test mode resets SimA to 0 A. The development-image tests start the relay in test mode
  because they inject faults through SimA; the hardened configuration starts it in normal mode.
- ACSE password authentication on both MMS servers (`-a` file, compared without an early exit).
  `mmsctl` reads the password from the environment, so it is not in the process list. Without TLS
  the password crosses the network in clear text; IEC 62351-4 would add TLS, which is not built.
- The breaker's `XCBR1.Pos` uses select-before-operate with enhanced security.

## 12. Replay protection and GOOSE message authentication

- The library accepts a replayed frame with a lower stNum (upstream issue #606): it marks a message
  invalid only when stNum is unchanged and sqNum not higher. [`evidence/replay-before.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/replay-before.txt) is a
  historical record: it shows a replayed trip opening the breaker with the programs from before
  the fix, which are not in the repository.
- Two layers against replay, both following the idea of IEC 62351-6: the breaker accepts a frame
  only if it moves forward (higher stNum, or the same stNum and a higher sqNum) and its header time
  t is not older, with the publisher-restart exception; and goose_guard applies the same rule per
  APPID before any reader sees the frame.
- Without a key, a forged frame with higher counters and a current t is accepted, and afterwards the
  real relay's frames are dropped as old until it restarts. Only message authentication can stop
  this. The replay test shows the gap ([`evidence/replay-after.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/replay-after.txt)).
- Optional message authentication in goose_guard (`-k keyfile`), described in full in
  [`docs/GOOSE_AUTH.md`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/docs/GOOSE_AUTH.md):
  - a 56-byte extension after the APDU, outside the GOOSE Length, with its length in the low byte of
    Reserved1 and a CRC-16 in Reserved2. With this layout tshark decodes the GOOSE PDU with no
    message, and a receiver that does not know the extension reads a normal frame;
  - HMAC-SHA256, full 32-byte value, over the frame from the EtherType to the byte before the
    value, so the simulation bit is signed; compared with `CRYPTO_memcmp`;
  - OpenSSL 3 libcrypto from the QNX SDP (Apache-2.0, compatible with GPLv3; linked from the
    target, nothing copied), already in the images;
  - receive order: header, receive allowlist, extension shape, receive rate limit, HMAC, replay
    check. Cheap checks come first, and unsigned frames neither use up the real relay's
    rate-limit tokens nor move the replay state;
  - key file checks (O_NOFOLLOW, regular file, owner, mode, size; exit code 6 on failure), the key
    wiped on exit, core file limit 0;
  - with the key, a frame whose t is older than the last accepted one is dropped whatever its
    counters; the replay state survives a guard restart (shared memory) and a reboot (a state file
    with an HMAC);
  - on by default in the hardened images, off by default on the development image
    (`GOOSE_AUTH=1` turns it on for the tests and the demo).
- It follows the idea of IEC 62351-6 and does not comply with it. Gaps: one shared group key, no
  key rotation and no key server (IEC 62351-9), the key protected by uid and file mode only, and
  a layout not confirmed against the standard's text, so other devices may not accept the frames.

## 13. Testing

- Every test reports pass or fail against configured thresholds and writes its output to a file in
  [`evidence/`](https://github.com/ayaanabbasraza5/qnx-iec61850/tree/main/evidence). Every claim in the README points to one of these files.
- `scripts/test-all.sh [1|2|3]` runs one tier and prints a pass/fail table. Tier 1 needs no QNX
  SDP: host build, Linux library test, host unit tests, static analysis, secret scan, a short fuzz
  run, re-decode of the committed captures and the no-times check. Tier 2 adds the QNX cross-builds
  and the hardening check; tier 3 adds the images and every QEMU test. Five runs have their own
  scripts and are not part of any tier: the 2-hour soak ([`scripts/soak-test.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/soak-test.sh)), the ARM
  self-test ([`scripts/arm-selftest.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/arm-selftest.sh)), the goose_top test ([`scripts/goose-top-test.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/goose-top-test.sh)), the
  full fuzz run ([`scripts/fuzz.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/fuzz.sh); tier 1 runs a short one) and the first toolchain check
  ([`scripts/gate-test.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/gate-test.sh)). GitHub Actions runs tier 1,
  the static check and gitleaks; the QNX parts cannot run in public CI because the SDP is licensed
  per user.
- Fuzzing ([`scripts/fuzz.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/fuzz.sh)): five of the seven upstream libFuzzer targets, with ASan and UBSan
  against the patched library. The five are the ones that parse received data: GOOSE subscriber,
  MMS decode, MMS server PDU decode, ACSE and presentation. `fuzz_mms_encode` and
  `fuzz_mms_print` were not run; they decode with the same function as `fuzz_mms_decode` and then
  test the encoder and the print function. The guard's own header parser is tested separately
  with 20000 frames whose bytes after a valid header are changed at random
  ([`tests/test_goose_hdr.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/tests/test_goose_hdr.c)); the GOOSE target is seeded with the frames of the committed captures. Upstream
  ships no build files for them, so the script builds them in a copy and adds the missing
  `return 0` to `fuzz_goose_subscriber`. UBSan's `function` check is off: the library calls
  destructors through a cast to `void (*)(void*)`, which is undefined behaviour in C and stops every
  target at its first call. Fuzzing found the over-read in v1.6.2.1 that patch 0008 fixes (section 4).
- Static analysis ([`scripts/static-check.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/static-check.sh)): cppcheck over the project's code and the library files its
  patches touch, gcc `-fanalyzer` on the host and qcc's `-fanalyzer` on every program file; a
  compile error fails the step. Hardening ([`scripts/hardening-check.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/hardening-check.sh)): qchecksec and the
  fortified libc imports of each binary.
- Secret scan: gitleaks over the whole history and the working tree, locally and in CI. Its
  allowlist has two entries, each for exactly one line form of evidence file hashes that its
  generic rule took for keys. [`evidence/secret-scan.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/secret-scan.txt) is written before it is committed, so the
  commit count it records is one lower than the history that holds it. The record covers the
  history up to the commit before the one that holds it; later commits are scanned by CI on every
  push. Its "commits scanned" line is lower again, because gitleaks skips commits that change no text (a merge, a commit with
  only a binary capture, and an empty commit).
- Fault injection: [`scripts/inject/goose_inject.py`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/inject/goose_inject.py) sends replayed, forged, malformed and flood
  frames into the project's own QEMU socket network only. Frame loss and delay are made with the QEMU
  monitor (`set_link`, `filter-buffer`).
- Soak test ([`scripts/soak-test.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/soak-test.sh)): a trip cycle every minute for two hours, with a planned kill
  of the guard, relay or breaker, or a planned guard hang, every five cycles. A lost-GOOSE alarm in
  a cycle with a planned guard event is expected and counted; an alarm in any other cycle fails.
  The breaker counts a sequence error when the counters it receives skip a value. Frames sent
  while a guard is being restarted are lost, so each planned guard kill or hang may add one; the
  script fails if the count is higher than the number of planned guard events. The record's
  `sequenceErrors=2` is the count of the last breaker instance (started at cycle 110), which
  lived through two planned guard events (cycles 115 and 120). Its memory figures are not
  published (section 14); its first line says so and that the growth check passed.
- ARM: the library, patches and programs compile for aarch64le, and the 25-check library test
  passes on QNX 8.0 aarch64le under qemu-system-aarch64 with TCG. The relay, breaker and guard demo
  and the security policy were not run on ARM.
- The web demo page plays back evidence lines; [`scripts/build-demo-data.py`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/build-demo-data.py) builds its data from
  the evidence files and CI checks that the committed data matches them.

## 14. No timing figures

- The QNX licence this project was built under does not allow publishing performance results, so
  tests report pass or fail against configured settings.
- The repository publishes no measured times and no benchmark figures. Programs print no elapsed
  times, and the breaker has no gap-time counters. The memory sizes the soak test measures are not
  published either; its record keeps the result of the growth check (section 13).
- `scripts/notime.py fix` strips clock times from logs (slog2 time column, clock times, UtcTime
  values, cmake durations) and sets every pcap capture time to the frame number;
  `scripts/notime.py check` fails if any remain. The hour and minute that ls -l prints for a file
  are not covered and remain in a few records. Tier 1 and CI run the check over [`evidence/`](https://github.com/ayaanabbasraza5/qnx-iec61850/tree/main/evidence).
- Configured values stay, because they are settings, not results: the 5 ms protection period, the
  20 ms definite-time pickup delay, the 1000 ms heartbeat, the 2000 ms TAL, the 500 ms
  server-monitor timeout and the 200 ms HAL timeout. Protocol fields inside the captures (GOOSE
  header t, UtcTime data values) are left as they are and the decoders do not print them.
