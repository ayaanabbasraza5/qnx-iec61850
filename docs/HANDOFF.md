# Handoff

## Status (2026-12-11)
- **Gate passed.** QNX 8.0.0 boots in QEMU 8.2/KVM and runs qcc-built code (`evidence/guest-uname.txt`, `evidence/hello-run.txt`).
- **GitHub backup.** Remote `origin` = github.com/ayaanabbasraza5/qnx-iec61850, branch `main`. Pushed at each milestone. LICENSE is GitHub's GPL-3.0 file, unchanged.
- **Build.** libiec61850 v1.6.2.1 builds for QNX 8.0 x86_64 with upstream CMake, our toolchain file and 6 patches (`patches/README.md`). Library + 39 examples (`evidence/qnx-build-summary.txt`).
- **MMS.** Example self-test on QNX passes 25/25, same as Linux (`evidence/qnx-selftest.txt`, `evidence/linux-selftest.txt`). Linux clients read and control the QNX server through 127.0.0.1:10102 -> guest :102 (`evidence/mms-demo-client.txt`). tshark decodes 68 MMS PDUs (`evidence/mms-demo-tshark.txt`).
- **GOOSE, one guest.** Patches 0005 (cloning `/dev/bpf`, fcntl fix) and 0006 (BPF filter accepts 802.1Q tagged frames) make the upstream GOOSE examples work on vtnet0 (`evidence/goose-1guest.txt`).
- **GOOSE, two guests.** Guest A runs `goose_demo_pub`, guest B runs `goose_demo_sub` on vtnet1 (QEMU socket network). 25 sent, 25 on B's NIC, 25 received; 2 state changes with stNum +1 and sqNum reset to 0; 0 sequence errors (`evidence/goose-2guest-*.txt`, `evidence/goose-2guest.pcap`). Passed on two fresh runs.
- **Known limits.** tshark 4.2.2 asserts inside the GOOSE `allData` and some nested MMS PDUs; header fields decode. Only the BPF calls GOOSE needs were exercised (open, BIOCSETIF, BIOCIMMEDIATE, BIOCGBLEN, BIOCPROMISC, BIOCSETF, read, write); `Ethernet_setMode` and `Ethernet_addMulticastAddress` are still empty in the BSD HAL (promiscuous mode covers it). The tshark `vlan.priority` is 4 on the wire but the upstream `goose_observer` prints 0 (not investigated).

## How to reproduce
See README "Build and run". Long runs write to `logs/` (gitignored); evidence goes to `evidence/`.
Scripts that address guest B must clear `SSH_PORT`/`MMS_PORT`/`STATE_DIR` before sourcing `env.sh` with `GUEST=b` (env.sh keeps values already set); `goose-2guest.sh` does this.

## Next steps
1. Protection-relay application and QNX security policy (next prompt; not started).
2. Optional: send patches 0002, 0004, 0005, 0006 upstream.

## Final verification before submission (run as its own prompt at the end)
1. Clean clone of the GitHub repo into a fresh folder (not this working copy).
2. Fresh scratch folder; full rebuild from the pinned upstream tarball (fetch, checksum, patches, host + QNX builds, apps).
3. Rerun every test and demo exactly as written in the README: self-test, MMS demo, GOOSE one-guest, GOOSE two-guest (and the relay demo once it exists).
4. Check every README claim against a file in `evidence/`, and that the rerun results match the committed evidence.
5. Check the writing style rule in CLAUDE.md over README, docs and patch notes; check no secrets or large binaries are in the repo.
