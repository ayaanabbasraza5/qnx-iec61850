# The project in plain language (for answering judges' questions)

*Demonstration only. Not for use in a real substation or any safety-related system.*

## The one-minute version

A substation protects power equipment. When a fault happens (too much current), a protection
relay notices it and tells a circuit breaker to open. In modern substations that "open now"
message is an IEC 61850 GOOSE message: a raw Ethernet frame, sent to a multicast address,
repeated quickly at first and then once a second as a heartbeat.

libiec61850 is the open-source C library that many projects use for IEC 61850. It did not
build for QNX. We ported it to QNX 8.0, fixed what was broken, and built a small demo: a relay
on one QNX virtual machine, a breaker on another, and a QNX resource manager in between that
is the only program allowed to touch raw Ethernet.

## Words you will hear

- **IEC 61850:** the standard for substation communication. Two parts matter here: GOOSE and
  MMS.
- **GOOSE:** fast event messages on raw Ethernet (EtherType 0x88B8, usually in a VLAN tag with
  a priority). Each message has two counters: **stNum** goes up when the state changes (trip
  or no trip), **sqNum** goes up with each repeat of the same state and starts at 0 after a
  change. **TAL** (time allowed to live) says how long a receiver should wait for the next
  message before it assumes something is wrong. Our relay's TAL is 2000 ms (a setting).
- **MMS:** the client/server side over TCP port 102: read values, write settings, operate the
  breaker. Our host program `mmsctl` is the operator's tool.
- **Replay:** recording a real message and sending it again later. A trip replayed after the
  fault is cleared would open the breaker for no reason.
- **Forgery:** making a new message that looks valid, for example a trip with higher
  counters so it looks newer than anything the relay sent.

## What runs where

- **Guest A** (QNX 8.0 in QEMU): `goose_guard`, the `relay`, `slm` and `server-monitor`.
- **Guest B** (QNX 8.0 in QEMU): `goose_guard`, the `breaker`, `slm` and `server-monitor` on
  the production images. In `scripts/demo.sh` the script starts guest B's guard and breaker
  directly, without slm.
- **The host** (Linux): `mmsctl` to inject the test fault and operate the breaker; in tests,
  `goose_inject.py` sends replayed, forged and broken frames; `tshark` decodes the captures.
- The two guests share a QEMU "socket network": QEMU passes their Ethernet frames through UDP
  multicast on the host, so no root or bridge is needed.

## The QNX parts, and why each one is there

- **Resource manager (`goose_guard`).** On QNX, a "device" like `/dev/goose` is just a program
  that answers open, read and write messages. goose_guard opens `/dev/bpf` (raw Ethernet,
  served by io-sock) once and offers `/dev/goose` instead. The relay writes trip frames to
  it; the breaker reads from it. The guard checks every frame: only GOOSE, only to GOOSE
  multicast addresses, only from allowed writers, not too many per second, and not old.
- **Security policy (secpol).** Every program runs as its own non-root user with its own
  security type. The policy says which types may connect to which services and who may open
  `/dev/bpf` and `/dev/goose`. A process running as root but with the type `intruder_t` has no
  channel to io-sock, so it cannot open `/dev/bpf` at all. We made the policy the documented
  way: run everything with an open policy, let `secpolgenerate` record what was used, then
  tighten it by hand.
- **slm (System Launch Manager).** Starts the guard, waits until `/dev/goose` exists, then
  starts the relay or breaker, and restarts any of them that dies. On the production images
  it starts from the boot script.
- **server-monitor.** If a program blocks waiting for the guard and the guard never answers,
  the kernel tells server-monitor, which kills the guard; slm then starts a new one, and the
  relay and breaker reopen `/dev/goose`.
- **Timer pulses and SCHED_FIFO.** The relay's protection check runs in a real-time thread
  (SCHED_FIFO priority 40) woken by a periodic timer that sends a pulse (a small kernel
  message).
- **Priority inheritance through message passing.** When the relay's priority-40 thread writes
  the trip, the guard handles that write at priority 40 too, because QNX servers run at the
  priority of the client they are serving. Frames from the wire wake the guard with a pulse
  at priority 40.
- **slog2.** The system log; trips, alarms, refused frames and restarts go there.
- **mkqnximage.** Builds the QEMU images: a development image (root login with an ssh key
  only, used by the tests) and two production images (no ssh, no login shell; everything
  starts at boot).
- **qchecksec.** Checks that our binaries have the usual protections (RELRO, stack canary,
  PIE, NX).

## The security story in order

1. **Before:** a replayed trip frame opened the breaker (`evidence/replay-before.txt`). The
   library only rejects a frame with the same stNum and a sqNum that is not higher; a lower
   stNum passed (upstream issue #606).
2. **Replay check:** the guard and the breaker now accept a frame only if it moves forward
   (higher stNum, or same stNum and higher sqNum). A restarted relay starts again at stNum 1,
   so a restart is accepted only if its header time is newer.
3. **Gap:** a forged frame with very high counters still passed, and then the real relay's
   frames looked old and were dropped (`evidence/replay-after.txt`, "EXPECTED GAP").
4. **Signing:** with `goose_guard -k`, the sending guard adds an HMAC-SHA256 value (a
   keyed checksum) to every frame, and the receiving guard drops any frame without a valid
   value. Now a forged frame is dropped and the real relay keeps working. On by default in the
   production images.
5. **Over restarts and reboots:** the guard keeps its "last seen" table in shared memory (it
   survives a guard restart) and, with signing on, in a file protected by an HMAC (it
   survives a reboot).

The four limits of signing, in plain words (say them before anyone asks):

1. One shared key for everyone. Whoever has the key can sign anything.
2. No key rotation and no key server.
3. The key is protected only by file ownership and mode; the virtual machines have no
   hardware security chip.
4. We built the frame layout from public descriptions, not from the paid standard, so other
   vendors' devices may not accept our frames. It "follows the idea of IEC 62351-6"; it is
   not compliant, and we never say it is.

## Bugs found in the library

- **Patch 0007, VLAN priority.** The code read the priority with `& 0xF8 >> 5`. In C, `>>`
  binds tighter than `&`, so that is `& 7`, the wrong bits. Frames sent with priority 4 were
  reported as 0. Found by reading the code while checking a reviewer's claim.
- **Patch 0008, one-byte over-read.** A GOOSE frame with an empty payload passed the size
  check, and the parser read one byte past the end. Found by the library's own fuzz target
  under AddressSanitizer.
- Others patched during the port: `POLL_IN` instead of `POLLIN` (0002), `printf("%s", NULL)`
  in two examples, which crashes on QNX (0004), BPF device handling (0005), and a BPF filter
  that dropped VLAN-tagged GOOSE (0006).
- Not patched, to report: destructors called through a mismatched function pointer type
  (UBSan), a 1-byte leak seen once, a missing `return` in a fuzz target.

## Why there are no timing numbers

The QNX non-commercial licence (v7, clause 4.6(i)) does not allow publishing results of a
performance evaluation without BlackBerry's approval. So every test is pass/fail against a
configured threshold (for example "the breaker saw a valid message within the 2000 ms TAL"),
`scripts/notime.py` removes clock times from logs and captures, and the git history was
rewritten to remove early measurements. If a judge asks "how fast is it?", the answer is: we
chose not to publish that, because of the licence; the tests show it meets its configured
limits.

## Likely questions and short answers

- **Did you write a new IEC 61850 stack?** No. We ported libiec61850 and fixed bugs in it. Our
  own code is the relay, breaker, guard, tests and scripts.
- **Does it run on real hardware?** Not tested. x86_64 under QEMU with KVM, and the library's
  self-test on aarch64 under QEMU emulation. No real ARM board.
- **Is it secure enough for a substation?** No, and it is not meant to be. It is a
  demonstration. The threat model (`docs/THREAT_MODEL.md`) lists what is covered and what is
  open: no MMS over TLS, a shared signing key, root login on the development image.
- **Why a separate guard instead of giving the relay raw access?** So that one small program
  holds the dangerous right, the policy can enforce it, and a bug in the relay or the library
  cannot send arbitrary frames.
- **What if the guard dies?** slm restarts it; the relay and breaker reconnect. If it hangs,
  server-monitor kills it first. A hung relay or breaker is not restarted; the breaker's
  lost-GOOSE alarm shows it.
- **How did you use AI?** I set the goals and rules and reviewed each stage. Claude Code wrote
  and tested the code under my direction (Claude Opus 5.5, with Claude Fable 5.2 for design
  reviews). Gemini was used for independent research and review. Every result is checked by a
  test and recorded in `evidence/`.
- **What would you do next?** Send the patches upstream and the port to the QNX ports
  project, add MMS over TLS, add key management for signing, run on ARM hardware, and do a
  fresh two-hour soak run.

## Where to point people

- README: quick check, build tiers, evidence table.
- `evidence/auth-on/demo-run.txt`: the demo, step by step.
- The recorded demo page (GitHub Pages, `docs/demo/`).
- `docs/DECISIONS.md`: every decision with its reason.
