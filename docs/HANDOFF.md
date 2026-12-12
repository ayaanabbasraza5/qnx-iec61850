# Handoff

## Status (2026-12-11)
- **Port.** libiec61850 v1.6.2.1 builds for QNX 8.0 x86_64 with upstream CMake, our toolchain file and 6 patches (`patches/README.md`). Self-test 25/25, MMS demo with a Linux client, GOOSE in one guest and between two guests. GitHub `main` has every milestone.
- **Image.** `scripts/build-image.sh` builds the QEMU image with `--secpol=secure --policy=policy/secpol.txt`. Every test was rerun on this image; all evidence comes from it.
- **Relay demo (part 1).** `apps/relay/relay.c` on guest A: MMS server on 102, overcurrent logic in a SCHED_FIFO (prio 40) thread woken every 5 ms by a CLOCK_MONOTONIC timer pulse (MsgReceivePulse), trip sent as a GOOSE state change, events in slog2. `apps/relay/breaker.c` on guest B: opens on the trip, closed by an MMS direct control, refuses close while the trip is active. `scripts/relay-test.sh`: 17/17 (`evidence/relay-trip.txt`).
- **GOOSE supervision (part 2).** The breaker's SCHED_FIFO thread checks every 10 ms whether a valid message arrived within its TAL; alarm in slog2 and `LGOS1.St`/`AlmCnt` over MMS. SIGSTOP of the relay for 3 s raises it, SIGCONT clears it: 8/8 (`evidence/goose-alarm.txt`).
- **Self-healing (part 3).** QNX slm from the SDP (copied to `/data/demo`) restarts the relay after SIGKILL (`scripts/guest/relay-slm.xml`). The breaker accepts the restarted publisher (stNum 1, newer header time) and raises no lost-GOOSE alarm, so each restart finished within the TAL (`evidence/selfheal.txt`, pass/fail only).
- **Guard and policy (part 4).** `apps/goose-guard/goose_guard.c` serves `/dev/goose` and is the only BPF user; relay and breaker link `hal_goosedev.c` instead of the library's BPF HAL. Policy: guard uid 1101, relay 1102, breaker 1103, group 1100, each with its own type; `/dev/bpf` and `/dev/goose` permissions come from `mount_point` rules. `scripts/secpol-test.sh`: 11/11 (includes key-only ssh) (`evidence/secpol-test.txt`).
- **ARM (part 5).** Library, patches and apps cross-compile for aarch64le, 0 warnings in our code; not run (`evidence/aarch64-build.txt`).
- **Demo.** `scripts/demo.sh`: 15/15 steps, including a replayed trip frame that the guard drops and a hung guard that server-monitor kills (`evidence/demo-run.txt`). `DEMO_PAUSE=2` (default) paces it for recording.
- **tshark.** 4.6.9 from the Wireshark PPA decodes MMS (0 errors) and GOOSE including data values. The 4.2.2 assertion is gone.

## Review stage (started 2026-12-11)
Outside review findings are worked in the order 0, A, 1, B, S1, S4, T1, T6, S7, S2, S6, T5, then stretch items. Each item's result is in DECISIONS.md.
- **0. Licence.** Done. QNX non-commercial licence v7 clause 4.6(i) confirmed; no measured times are published (`evidence/qnx-licence-check.txt`, `scripts/notime.py`). Disclaimer at the top of README and in every program's start-up log.
- **A. Trip path priority.** Done. Relay sends the trip before logging; breaker receives in its own SCHED_FIFO 40 thread (threadless receiver); guard at SCHED_FIFO 40 with its BPF pulse at 40; mlockall in all three (no-op on 8.0, needs mem_lock). Evidence: `evidence/trip-priorities.txt`, `evidence/relay-trip.txt`.
- **1. Device that starts itself.** Done. Two image kinds from `scripts/build-image.sh`: `dev` (root only, random password, key-only ssh; used by the tests) and `prod-a`/`prod-b` (no sshd, qconn or console shell; slm at boot starts goose_guard, waits for `/dev/goose`, then the relay or breaker, and supervises all three). Relay and breaker reopen `/dev/goose` after a guard restart. Production image proved from outside only (console log, MMS, GOOSE capture): `scripts/prod-test.sh` 21/21 (`evidence/prod-test.txt`). Supervision on the dev image: `scripts/supervise-test.sh` 44/44 (`evidence/supervise-test.txt`).
- **B. Replay and GOOSE firewall.** Done. Before: a replayed trip opened the breaker (`evidence/replay-before.txt`). After: guard and breaker both drop frames that do not move forward; guard allowlist and rate limit on writes; malformed frames counted and dropped; a real trip still works; the forged-frame gap is shown (`evidence/replay-after.txt`, `scripts/replay-test.sh`, `scripts/inject/goose_inject.py`). Demo has a replay step.
- **S1. GOOSE input checks.** Done. Five rules in the breaker, each with a negative frame in the replay test; LGOS1 NdsCom, SimSt, ConfRevNum. Upstream #603 not confirmed in our source; a VLAN TCI decoding bug found instead and fixed in patch 0007.
- **S4. MMS access control.** Done. Relay LLN0.Mod (1 on, 3 test); settings and the SimA test input read-only outside test mode; ACSE password on both MMS servers; breaker XCBR1.Pos select-before-operate with enhanced security. `scripts/access-test.sh` 15/15 (`evidence/access-test.txt`).
- **T1. Fuzzing.** Done (summary regenerated in a final run). Five upstream fuzz targets built by `scripts/fuzz.sh` (libFuzzer, ASan, UBSan). Found a heap over-read in the GOOSE receiver (empty APDU), fixed by patch 0008 with a regression input. Summary: `evidence/fuzz-summary.txt`.
- **T6. Judge path.** Done. `scripts/test-all.sh 3`: 26/26 (`evidence/test-all.txt`). `scripts/preflight.sh`, `scripts/test-all.sh [1|2|3]`, clone fallback in `scripts/fetch-upstream.sh`, `.github/workflows/ci.yml` (tier 1, static check, gitleaks).
- **S7. Threat model.** Done: `docs/THREAT_MODEL.md`.
- **S2. Hardening.** Done: FORTIFY level 2 and format-security errors for QNX builds; `scripts/hardening-check.sh`, `evidence/hardening.txt`.
- **S6. Repo hygiene.** Done: `scripts/secret-scan.sh` (gitleaks, `evidence/secret-scan.txt`), `THIRD_PARTY_NOTICES.md`, `SECURITY.md`.
- **T5. Static analysis.** Done: `scripts/static-check.sh`, `evidence/static-check.txt`; one cppcheck warning and two analyzer warnings fixed. Corrected afterwards: four demo files had not compiled under the qcc analyzer (missing include folder); now all compile, 0 warnings.
- **Stretch: T4 soak.** `scripts/soak-test.sh 120`. First 2-hour run: all trip cycles and restarts correct, memory flat, but one expected lost-GOOSE alarm (planned guard kill) failed a wrongly written rule; rule fixed and the same data re-scored by `scripts/soak-rescore.py`: PASS (`evidence/soak-test.txt`, note at the top). A fresh full run with the fixed script belongs in the final clean-clone re-run.
- **Stretch: goose_top.** Done. `apps/goose-guard/goose_top.c`, new devctl `DCMD_GOOSE_GET_APPIDS` in the guard, `scripts/goose-top-test.sh` 4/4 (`evidence/goose-top.txt`). Replay and supervise tests rerun with the changed guard: pass.
- **Stretch: aarch64 run.** Done on 2026-12-12 after the virtio packages were installed: `scripts/arm-selftest.sh` 25/25 under qemu-system-aarch64 with TCG (`evidence/arm-selftest.txt`, `evidence/arm-boot.txt`). Earlier state: With `com.qnx.qnx800.target.qemuvirt` installed the aarch64le image builds and the IFS boots under qemu-system-aarch64 (TCG), but `devb-virtio` for aarch64le is not installed, so the disk does not mount (`evidence/arm-boot-attempt.txt`). `scripts/arm-selftest.sh` checks both files and is ready. x86_64 unaffected by the package install: `scripts/test-all.sh 3` 26/26 afterwards (`evidence/test-all.txt`).

## Stage W1, ARM, CI, history (started 2026-12-12)
- **W1. Hung guard.** Done. server-monitor started by slm on both images (uid 1104, type server_monitor_t) kills a goose_guard that leaves an unblock request unanswered for 500 ms; slm restarts the guard; relay and breaker reconnect; a trip still works. Test hook `goose_guard -H` + `goose_hang` (dev image only). HAL timeouts 200 ms on write/read. `scripts/supervise-test.sh` 44/44, `scripts/demo.sh` 15/15, `scripts/prod-test.sh` 21/21. Policy found with secpolgenerate (`evidence/server-monitor-secpolgen.txt`).
- **CI.** GitHub Actions passed on 8b5fcfa, 7eace7a and e51a730 and on every later push checked.
- **H. History rewrite.** Done: measured times removed from all history with git-filter-repo; verified on a fresh clone; force-pushed (head deb583c). See DECISIONS.
- **ARM.** Done: `scripts/arm-selftest.sh` 25/25 on aarch64le under QEMU TCG (`evidence/arm-selftest.txt`).
- **x86_64 images and the new QNX packages.** Unchanged (`evidence/x86-image-compare.txt`). Full tier 3 afterwards (with W1): `scripts/test-all.sh 3` 26/26 (`evidence/test-all.txt`).

## Branch goose-auth (started 2026-12-12)
- **Built, not merged.** Optional GOOSE message authentication in goose_guard (`-k keyfile`, off by default), built from `docs/GOOSE_AUTH.md` with five changes from an independent review (section 8 there; DECISIONS 2026-12-12). New code: `apps/goose-guard/goose_auth.c|h`, `goose_mac.h`, `goose_mac_openssl.c` (HMAC-SHA256 from the SDP's OpenSSL 3 libcrypto), `tests/test_goose_auth.c`, `scripts/auth-test.sh`; injector `--key` and `auth-*` commands. Relay, breaker and library unchanged.
- **Switch.** `GOOSE_AUTH=1` for the test scripts, `scripts/test-all.sh` and `scripts/build-image.sh prod-a|prod-b`. The key is made once in `$QNX_WORK/goose-auth/goose.key` (never in git; `.gitignore` has `*.key`).
- **Results.** See the end report of this stage and `evidence/auth-test.txt` (both modes), `evidence/auth-on/` (full tier-3 run and production images with it on), `evidence/test-all.txt` (off).
- **Main.** Not changed. Merge only when the user decides.

## Licence: what the user should know
- History: rewritten on 2026-12-12 (stage H, see DECISIONS): every version of every evidence, README, docs and patch file and every commit message is cleaned of measured times; backup bundle in $QNX_WORK/backup. Old commit ids may stay visible on GitHub by direct URL until GitHub support purges them; clones made before the rewrite still have the old history.
- Clause 4.2.5 (high-risk applications need BlackBerry's written consent in advance) may apply to a protection relay demo. It is a lab demo with a simulated input, and it carries the disclaimer, but only BlackBerry can say whether that is enough. Asking the organisers settles this too.

## For the README (collected this stage; the README itself is rewritten in the next prompt)
- Disclaimer line at the top: "Demonstration only. Not for use in a real substation or any safety-related system."
- Licence: no measured times; tests are pass/fail against configured thresholds. Evidence: `evidence/qnx-licence-check.txt`. Tool: `scripts/notime.py` (fix, check). Limit: pcap capture times are the frame number, not real time; GOOSE header t and UtcTime values inside frames are real.
- The 20 ms relay setting is a definite-time pickup delay (configured), not a measurement.
- Trip path at one priority: relay protection thread, goose_guard on both guests and the breaker's goose-rx thread all at SCHED_FIFO 40 while a trip is active (`evidence/trip-priorities.txt`). The library's MMS threads stay at 10. Limit: io-sock's receive path runs at its own priority.
- Fast GOOSE retransmission after a state change: 10, 20, 40 ... 640 ms, then the 1000 ms heartbeat (configured, follows the IEC 61850-8-1 idea; not measured).
- mlockall() is called but is a no-op on QNX 8.0 (all memory is locked); it needs the mem_lock ability in the policy.
- Two image kinds (`scripts/build-image.sh dev | prod-a | prod-b`). Dev: root is the only user, its password is random and not stored, ssh takes keys only (`evidence/secpol-test.txt`, password login refused). Prod: no sshd, qconn or console shell; the ssh binary is still in the image but nothing starts it. At boot slm starts goose_guard, waits for /dev/goose, then the relay (A) or breaker (B); each runs under its own uid and type. Evidence: `evidence/prod-test.txt`, `evidence/prod-console-{a,b}.txt`, `evidence/prod.pcap`, `evidence/prod-tshark.txt`.
- Replay protection (follows the idea of IEC 62351-6, no authentication): before/after evidence `evidence/replay-before.txt`, `evidence/replay-after.txt`. Upstream issue #606 confirmed in v1.6.2.1. Gap: a forged frame with higher counters is accepted and then locks out the real relay until it restarts.
- goose_guard as a small GOOSE firewall: write allowlist per uid/APPID/destination, rate limit per uid, receive-side drop of old or malformed frames, all counted (`net_probe -s`). Host injector `scripts/inject/goose_inject.py` (our QEMU network only).
- GOOSE input checks in the breaker: ndsCom, confRev, data set reference, simulation flag, member count/type; LGOS1 NdsCom, SimSt, ConfRevNum (names from the review, not checked against IEC 61850-7-4).
- Patch 0007: upstream VLAN priority/ID decoding bug in parseGooseMessage(); goose_observer now shows the priority on the wire. Upstream #603 (off-by-one) not found in v1.6.2.1.
- Host unit test of the guard's header parser with ASan/UBSan, gcc and clang (`scripts/host-tests.sh`).
- MMS access control: ACSE password on relay and breaker. It crosses the network in clear text: IEC 62351-4 would add TLS and certificate-based authentication, which we did not build; relay settings and test input read-only outside test mode (LLN0.Mod = 3); breaker control select-before-operate with enhanced security. Evidence `evidence/access-test.txt`, `evidence/prod-test.txt` (production image refuses MMS without the password and refuses the test input in normal mode).
- Fuzzing with the upstream libFuzzer targets under ASan/UBSan (`scripts/fuzz.sh`, `evidence/fuzz-summary.txt`); found and fixed a 1-byte over-read in the GOOSE receiver (patch 0008, regression input `tests/fuzz-regress/goose-empty-apdu.bin`). Upstream report items: that bug, the VLAN decoding bug (0007), destructor calls through an incompatible function pointer type (UBSan `function`), an unexplained 1-byte leak seen once, and the missing `return` in fuzz_goose_subscriber.c.
- Judge path: `scripts/preflight.sh` (tool versions, SDP baseline, KVM/TCG, tier) and `scripts/test-all.sh [1|2|3]` (pass/fail table). Tier 1 needs no QNX SDP. CI on GitHub Actions runs tier 1, cppcheck/-fanalyzer and gitleaks; QNX parts cannot run there (SDP licence).
- The 25-check self-test also runs on Linux against the same patched library (`scripts/host-selftest.sh`).
- Threat model `docs/THREAT_MODEL.md` (maps to IEC 62351 / IEC 62443 ideas, no compliance claim).
- Hardening: qcc defaults give full RELRO, canaries, PIE, NX; we add FORTIFY 2 and -Werror=format-security (`evidence/hardening.txt`). qchecksec cannot see FORTIFY in qcc builds (section name), recorded.
- Static analysis clean after fixes (`evidence/static-check.txt`); secret scan clean over the whole history (`evidence/secret-scan.txt`).
- goose_top: per-APPID view of what the guard sees (last stNum/sqNum, TAL, within TAL yes/NO, passed and dropped counts) once a second (`evidence/goose-top.txt`). Shows no times.
- Soak test: two hours of trip cycles with a planned kill every five minutes; every trip worked, every killed program came back, no unplanned restarts, memory flat (`evidence/soak-test.txt`). Say that the alarm rule was corrected after the run and the same data re-scored, until the fresh run in the final verification replaces it.
- ARM: the library, patches and apps compile for aarch64le (`evidence/aarch64-build.txt`), and the 25-check library self-test passes on QNX 8.0 aarch64le under qemu-system-aarch64 with TCG, no KVM (`evidence/arm-selftest.txt`). Not run on ARM: the relay, breaker and guard demo, and the security policy (the ARM image has none). No real ARM hardware.
- Optional GOOSE message authentication (off by default; branch goose-auth until merged): with `goose_guard -k`, the guard adds an HMAC-SHA256 value to every GOOSE frame it sends and, on receive, drops frames without a valid one after cheap checks (allowlist, extension shape, receive rate limit) and before its replay check. The relay, breaker and library are unchanged. It follows the idea of the IEC 62351-6 extension (value after the APDU, Reserved fields used) but is not compliant: the extension layout is taken from public descriptions and not checked against the standard (CRC parameters and tag numbers not confirmed), one pre-shared key in a file protected by uid and file mode, no key management, no rotation, not tested against other devices. tshark still decodes the GOOSE PDU and shows the extension as a trailer. Evidence: `evidence/auth-test.txt` (same attacks with it off and on), `evidence/auth-test-tshark.txt`, `evidence/goose-auth-tshark.txt`, `evidence/auth-on/`. Limits: anyone with the key can forge; the replay state survives a guard restart but not a reboot.
- Out of scope this week: GOOSE authentication with managed keys, MMS over TLS, Sampled Values, SCL configuration, PTP time sync, a web dashboard, comparisons with Linux.
- Boot-time security self-check on the production image: net_probe as root (intruder_t) and as the relay's uid, results on the serial console.
- Supervision (`evidence/supervise-test.txt`): kill goose_guard, relay or breaker and slm starts it again; relay and breaker keep running through a guard restart and reopen /dev/goose; a trip still opens the breaker after each restart; frames dropped or delayed past the TAL raise the alarm, which clears when frames return. Limits shown by the same test: slm does not detect a hung program (SIGSTOP), and nothing restarts slm itself.
- Hung guard (`evidence/supervise-test.txt`, `evidence/demo-run.txt` step 14, `evidence/prod-test.txt`): QNX server-monitor, started by slm on both images with its own uid and security type, kills a goose_guard that does not answer an unblock pulse within 500 ms (configured); slm starts a new guard and the relay and breaker reconnect. A test-only devctl (guard started with -H, development image only) makes the guard hang. Limits: it catches only a guard that hangs while a client waits for its reply; a relay or breaker that hangs is found only by the breaker's lost-GOOSE alarm; nothing restarts slm.

## Known limits
- The root ssh login (`user_root_t`) can open `/dev/bpf`: it needs io-sock for ssh, io-sock serves `/dev/bpf` on the same channel (secpolcompile refuses a separate channel type), and root passes the ACL. Only a root process without a channel to io-sock (`intruder_t`) is refused.
- `user_root_t` holds `network/privport` so the upstream example servers in the earlier tests can listen on 102 from the root login.
- slm restarts programs that exit or die, not ones that hang; server-monitor turns a hung goose_guard (one that does not answer an unblock pulse) into a death; a hung relay or breaker is not restarted; nothing restarts slm. On the dev image slm is started from the test scripts; on the production image from the boot script.
- The production image has no login at all; it can only be observed through the serial console, MMS and the GOOSE network. Changing it means rebuilding it.
- Self-heal and secpol tests still use the older one-component `relay-slm.xml` (relay only); supervise-test, demo (guest A, with the test hook), soak and the production images use `slm-a.xml`/`slm-b.xml`.
- Demo uids are numeric and not in `/etc/passwd`.
- `Ethernet_setMode` and `Ethernet_addMulticastAddress` are empty in the BSD HAL.
- No GOOSE authentication: a forged frame with higher counters is accepted (replay test shows it).
- No MMS TLS: the ACSE password crosses the network in clear text. One shared password; no per-user roles.
- Dev-image tests run the relay in test mode (`-T`) because they inject faults through SimA.
- Guard A counts the relay's own looped-back frames as rxReplayDropped (QEMU socket network artefact).
- After `mkqnximage --secpol=...` the image must be rebuilt with `--build` (build-image.sh does this): mkqnximage does not notice a changed policy file.
- QEMU 8.2 corrupts the `disk-qemu.vmdk` descriptor over many boots; `start-qemu.sh` uses the raw `disk-qemu` file.

## How to reproduce
See README "Build and run". Long runs write to `logs/` (gitignored); evidence goes to `evidence/`.
Scripts that address guest B must clear `SSH_PORT`/`MMS_PORT`/`STATE_DIR` before sourcing `env.sh` with `GUEST=b`; `scripts/lib-guests.sh` does this. On QNX, `slay` exits with the number of processes it signalled, so scripts with `set -e` add `|| true`.
To change the policy: build with `scripts/build-image.sh --secpol=open`, run the programs, read `/dev/secpolgenerate/policy`, edit `policy/secpol.txt`, rebuild with `scripts/build-image.sh`.

## Next steps
1. Final verification (below), as its own prompt.
2. Devpost write-up and video (`scripts/demo.sh` is the script for the recording).
3. Optional: send patches 0002, 0004, 0005, 0006 upstream; start slm and the guards from the boot script.

## Final verification before submission (run as its own prompt at the end)
1. Clean clone of the GitHub repo into a fresh folder (not this working copy).
2. Fresh scratch folder; full rebuild from the pinned upstream tarball (fetch, checksum, patches, host + QNX builds, apps, image with the policy).
3. Rerun every test and demo exactly as written in the README: self-test, MMS demo, GOOSE one-guest, GOOSE two-guest, relay test, self-heal test, security test, aarch64 check, demo.sh.
4. Check every README claim against a file in `evidence/`, and that the rerun results match the committed evidence.
5. Check the writing style rule in CLAUDE.md over README, docs and patch notes; check no secrets or large binaries are in the repo.
