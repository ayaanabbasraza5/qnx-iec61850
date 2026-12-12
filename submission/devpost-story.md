# IEC 61850 GOOSE and MMS on QNX 8.0

*Demonstration only. Not for use in a real substation or any safety-related system.*

## Inspiration

In a substation, the message that opens a circuit breaker during a fault is often a GOOSE
frame: a raw Ethernet multicast from a protection relay, defined by IEC 61850. It has to
arrive quickly and reliably, and it has to be real. QNX is used in exactly this kind of
system, yet when I looked for an open IEC 61850 stack I could build for QNX 8.0, I found none.
libiec61850 is the open-source library many projects use, but it had no QNX build.

[Ayaan: add one or two sentences of your own here, for example what first got you interested
in substations or QNX.]

So the plan for the week was: port the library, then build a small relay and breaker on top of
it, and use QNX's own tools (resource managers, the security policy, slm) to make the
dangerous part, raw Ethernet access, small and supervised.

## What it does

- **The port.** libiec61850 v1.6.2.1 builds for QNX 8.0 x86_64 with upstream CMake, a qcc
  toolchain file and eight small patches. The library's self-test passes 25 of 25 on QNX
  x86_64, and the same self-test passes on QNX 8.0 aarch64le under emulation.
- **The demo.** Two QNX 8.0 guests in QEMU. Guest A runs a protection relay: an overcurrent
  check in a SCHED_FIFO thread woken by a timer pulse, with an MMS server. Guest B runs a
  breaker. I inject a fault over MMS, the relay sends a GOOSE trip, and the breaker opens.
- **The guard.** No program except `goose_guard` may open `/dev/bpf`. It is a QNX resource
  manager that serves `/dev/goose`, sends only GOOSE frames, drops replayed and malformed
  ones, and can sign every frame with HMAC-SHA256 (following the idea of IEC 62351-6, not
  compliant with it). The security policy gives every program its own type, so even a root
  process of the wrong type is refused raw Ethernet.
- **It keeps running.** slm starts everything at boot on the production images and restarts
  what dies; server-monitor kills the guard if it hangs; the relay and breaker reconnect.
- **The evidence.** Every result is a pass/fail file in `evidence/`, and a web page plays the
  recorded runs back step by step.

## How I built it

I set the direction and reviewed every stage; Claude Code (Anthropic) wrote and tested the code
under my direction, mostly with Claude Opus 5.5, with Claude Fable 5.2 for design reviews. I
used Gemini for independent research and second opinions. Each stage worked the same way: I
wrote the goal and the rules (no measured times, no compliance claims, every claim backed by a
file), Claude Code built and tested it, a separate review read the result cold, and the
findings were fixed and tested again before we moved on. The decision log
(`docs/DECISIONS.md`) records every choice with its reason.

Tools: QNX SDP 8.0 (qcc, mkqnximage, secpol, slm, server-monitor, qchecksec), QEMU with KVM,
tshark to decode every capture, libFuzzer with ASan and UBSan, cppcheck, gitleaks, and GitHub
Actions for the parts that run without QNX.

## Challenges

- **Small porting bugs with big effects.** QNX libc crashes on `printf("%s", NULL)`, where
  glibc prints "(null)", and two upstream examples did that. The BSD Ethernet code used
  `ioctl(F_GETFL)` and passed a pointer to `F_SETFL`, and its packet filter dropped every
  VLAN-tagged GOOSE frame. Each became a patch.
- **Bugs in the library itself.** Checking a reviewer's claim, I read the GOOSE receive code
  and found the VLAN priority decoded with the wrong operator precedence (patch 0007). The
  upstream fuzz target, run under ASan, found a one-byte over-read on an empty GOOSE message
  (patch 0008).
- **Starting everything at boot under a strict policy.** slm could not load libexpat when
  started from the boot script under its own type, and needed channel rules nobody had needed
  from an ssh shell. server-monitor silently did nothing until `secpolgenerate` showed it
  needed `signal:0`.
- **The licence.** The QNX non-commercial licence does not allow publishing performance
  results. Every test therefore reports pass/fail against configured thresholds, a script
  strips clock times from logs and captures, and I rewrote the git history to remove early
  measurements.
- **Signing without breaking things.** tshark's PRP decoder once mistook the last bytes of an
  HMAC value for a PRP trailer and failed a check. A restarted relay is accepted by its newer
  header time, so its clock matters; that limit is written down with a recovery step.

## Accomplishments that I'm proud of

- A replayed trip opened the breaker before this work, and the evidence shows it. Now the
  guard drops it, and with signing on a forged trip with higher counters is dropped too, while
  the real relay is not locked out.
- The production images have no login at all and are tested from outside only: serial
  console, MMS and a capture of the GOOSE network.
- Every claim in the README points to a file you can read, and the captures decode on any
  machine with tshark.

## What I learned

- How a QNX resource manager works, and why message passing matters: the guard runs at the
  priority of the relay that writes the trip.
- How to build a security policy the documented way: run everything with `--secpol=open`,
  read what `secpolgenerate` recorded, then tighten it by hand.
- That "it works" is not enough for a security feature: the reviews found a replay path
  through my first version of signing, and each limit now has a test or is written down.

## What's next

- Send patches 0007 and 0008 and the other findings to the library's maintainers, and the
  port as a recipe to the QNX ports project.
- MMS over TLS (the library supports it with mbedTLS), and key management for GOOSE signing.
- Run the relay demo on ARM hardware, not only the library self-test under emulation.
- A fresh two-hour soak run; the current soak result is a re-scored first run.
