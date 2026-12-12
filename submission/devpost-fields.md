# Devpost fields (ready to paste)

Fill the three placeholders marked `[TODO]` before submitting. The GitHub Pages links work only
after Pages is turned on for the repository (Settings, Pages, branch `main`, folder `/docs`).

## Project name

IEC 61850 GOOSE and MMS on QNX 8.0

## Elevator pitch (tagline, at most 200 characters)

libiec61850 ported to QNX 8.0, with a relay and breaker demo where one resource manager owns
raw Ethernet, secpol confines every program, and slm keeps it all running.

## Category

Open-Source Contribution & Ports

## About the project

Paste `submission/devpost-story.md` (without its first heading line).

## Built with

C, QNX SDP 8.0, QNX Neutrino 8.0, qcc, mkqnximage, QNX security policy (secpol),
System Launch Manager (slm), server-monitor, slog2, io-sock, qchecksec, libiec61850, CMake,
OpenSSL libcrypto (from the QNX SDP), QEMU, KVM, tshark, Python, Bash, libFuzzer,
AddressSanitizer, UndefinedBehaviorSanitizer, cppcheck, gitleaks, GitHub Actions, GitHub Pages

## Try it out links

- Repository: https://github.com/ayaanabbasraza5/qnx-iec61850
- Recorded demo page: https://ayaanabbasraza5.github.io/qnx-iec61850/demo/
- Codelab: https://ayaanabbasraza5.github.io/qnx-iec61850/codelab/

## Video demo link

[TODO: YouTube or Vimeo link]

## Upstream project

https://github.com/mz-automation/libiec61850 (v1.6.2.1, GPL-3.0)

## Pull request to the QNX ports project

[TODO: link to the qnx-ports/build-files pull request]

## Image gallery

Upload in this order (all 1500 x 1000, made by `scripts/make-images.py` from the evidence
files):

1. `submission/images/thumbnail.png` (also the thumbnail)
2. `submission/images/01-architecture.png`
3. `submission/images/02-demo-run.png`
4. `submission/images/03-trip-on-the-wire.png`
5. `submission/images/04-replay.png`
6. `submission/images/05-forged-trip.png`
7. `submission/images/06-hung-guard.png`
8. `submission/images/07-security-policy.png`
9. `submission/images/08-test-all.png`

If the gallery allows only eight images besides the thumbnail, leave out `08-test-all.png`.

## AI tools used

The idea, direction and review of every stage were mine. Claude Code (Anthropic) wrote and
tested the code under my direction, mostly with Claude Opus 5.5, with Claude Fable 5.2 for
design reviews. Gemini was used for independent research and review. Each stage had a written
goal and rules from me, was built and tested by Claude Code, was read by a separate review, and
its findings were fixed and tested again before the next stage. The decision log in
`docs/DECISIONS.md` records each choice and why.

## Testing instructions for judges

Without a QNX licence (about two minutes, needs git and tshark 4.6 or newer):

```bash
git clone https://github.com/ayaanabbasraza5/qnx-iec61850
cd qnx-iec61850
scripts/decode-goose-pcap.sh evidence/relay-run.pcap | head -30
```

Frame 5 is the relay's trip (stNum 1 to 2, sqNum back to 0, value True). The pass/fail tables
of the last full runs are `evidence/test-all.txt` and `evidence/auth-on/test-all.txt`. The
recorded demo page plays back each scenario with the evidence line behind every step.

With QNX SDP 8.0 installed (your own licence) on Linux or WSL2 with QEMU:

```bash
scripts/preflight.sh          # tool versions, SDP baseline, KVM or TCG, highest tier
scripts/test-all.sh 3         # every build and test, pass/fail table at the end (a long run)
GOOSE_AUTH=1 scripts/demo.sh  # the demo story, one line per step
```

No root is needed on the host. Scratch files go to `~/qnx-work`.

## Where QNX is used (short form)

- **Resource manager:** `goose_guard` serves `/dev/goose` and is the only program that opens
  `/dev/bpf` (io-sock); the relay and breaker use `/dev/goose` instead of raw Ethernet.
- **Security policy:** every program runs non-root with its own type; `mount_point` rules set
  who may open `/dev/bpf` and `/dev/goose`; a root process of type `intruder_t` is refused.
- **slm:** starts the guard, waits for `/dev/goose`, starts the relay or breaker, restarts
  what dies; on the production images from the boot script.
- **server-monitor:** kills a guard that leaves an unblock request unanswered; slm restarts it.
- **Timer pulses, SCHED_FIFO and message passing:** the protection loop runs in a SCHED_FIFO
  40 thread woken by a timer pulse; the guard handles the relay's trip at the relay's
  priority and wakes on BPF input through an `ionotify` pulse at priority 40.
- **slog2:** trips, alarms, refused frames and restarts.
- **mkqnximage:** a development image and two production images with no login.
- **qchecksec:** RELRO, stack canaries, PIE and NX checked on our binaries.

## Disclaimer (put at the top of the About text as well)

Demonstration only. Not for use in a real substation or any safety-related system.
