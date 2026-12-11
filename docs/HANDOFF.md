# Handoff

## Status (2026-12-11)
- **Port.** libiec61850 v1.6.2.1 builds for QNX 8.0 x86_64 with upstream CMake, our toolchain file and 6 patches (`patches/README.md`). Self-test 25/25, MMS demo with a Linux client, GOOSE in one guest and between two guests. GitHub `main` has every milestone.
- **Image.** `scripts/build-image.sh` builds the QEMU image with `--secpol=secure --policy=policy/secpol.txt`. Every test was rerun on this image; all evidence comes from it.
- **Relay demo (part 1).** `apps/relay/relay.c` on guest A: MMS server on 102, overcurrent logic in a SCHED_FIFO (prio 40) thread woken every 5 ms by a CLOCK_MONOTONIC timer pulse (MsgReceivePulse), trip sent as a GOOSE state change, events in slog2. `apps/relay/breaker.c` on guest B: opens on the trip, closed by an MMS direct control, refuses close while the trip is active. `scripts/relay-test.sh`: 17/17 (`evidence/relay-trip.txt`).
- **GOOSE supervision (part 2).** The breaker's SCHED_FIFO thread checks every 10 ms whether a valid message arrived within its TAL; alarm in slog2 and `LGOS1.St`/`AlmCnt` over MMS. SIGSTOP of the relay for 3 s raises it, SIGCONT clears it: 8/8 (`evidence/goose-alarm.txt`).
- **Self-healing (part 3).** QNX slm from the SDP (copied to `/data/demo`) restarts the relay after SIGKILL (`scripts/guest/relay-slm.xml`). The breaker accepts the restarted publisher (stNum 1, newer header time). Gaps in `evidence/selfheal.txt`, measured in QEMU, not a performance claim.
- **Guard and policy (part 4).** `apps/goose-guard/goose_guard.c` serves `/dev/goose` and is the only BPF user; relay and breaker link `hal_goosedev.c` instead of the library's BPF HAL. Policy: guard uid 1101, relay 1102, breaker 1103, group 1100, each with its own type; `/dev/bpf` and `/dev/goose` permissions come from `mount_point` rules. `scripts/secpol-test.sh`: 9/9 (`evidence/secpol-test.txt`).
- **ARM (part 5).** Library, patches and apps cross-compile for aarch64le, 0 warnings in our code; not run (`evidence/aarch64-build.txt`).
- **Demo.** `scripts/demo.sh`: 13/13 steps (`evidence/demo-run.txt`). `DEMO_PAUSE=2` (default) paces it for recording.
- **tshark.** 4.6.9 from the Wireshark PPA decodes MMS (0 errors) and GOOSE including data values. The 4.2.2 assertion is gone.

## Known limits
- The root ssh login (`user_root_t`) can open `/dev/bpf`: it needs io-sock for ssh, io-sock serves `/dev/bpf` on the same channel (secpolcompile refuses a separate channel type), and root passes the ACL. Only a root process without a channel to io-sock (`intruder_t`) is refused.
- `user_root_t` holds `network/privport` so the upstream example servers in the earlier tests can listen on 102 from the root login.
- slm is started from the scripts, not at boot; nothing supervises slm, goose_guard or the breaker.
- Demo uids are numeric and not in `/etc/passwd`.
- `Ethernet_setMode` and `Ethernet_addMulticastAddress` are empty in the BSD HAL; `goose_observer` prints VLAN priority 0 although the wire shows 4 (not investigated).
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
