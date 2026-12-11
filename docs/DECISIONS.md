# Decisions

- 2026-12-11: Target QNX SDP 8.0 (8.0.6 packages), x86_64, guest run in QEMU 8.2 with KVM on WSL2.
- 2026-12-11: Use QEMU user-mode networking with port forwarding (host 2222 -> guest 22), so no root or bridge is needed.
- 2026-12-11: New standalone repo (not a GitHub fork). Upstream libiec61850 is fetched by pinned URL + SHA-256; we keep only patches, build files and our code. Licence: GPLv3 to match upstream.
- 2026-12-11: GOOSE demo uses two QNX guests on a QEMU socket network (no root): guest A = protection relay / publisher, guest B = subscriber. Frames are captured on that network with QEMU filter-dump to .pcap and decoded on the host with tshark. The existing user-mode NIC stays for SSH and MMS (host 10102 -> guest 102). Two-guest setup is built after the MMS port works.
- 2026-12-11: Pin upstream libiec61850 v1.6.2.1 (latest stable GitHub release, 2026-09-24), tarball SHA-256 a0c970b0…afb514 (full value in scripts/fetch-upstream.sh).
- 2026-12-11: Build image with mkqnximage but launch QEMU with our own script (scripts/start-qemu.sh): the stock runimage uses a root-only bridge.
- 2026-12-11: Build with upstream CMake plus our toolchain file `cmake/qnx800-x86_64.cmake` (qcc, gcc_ntox86_64). On QNX the HAL uses the upstream BSD sources (sockets, BPF Ethernet, pthreads) and the Linux file provider (patches 0001, 0003).
- 2026-12-11: Features off for now: TLS (mbedTLS is not fetched, so CONFIG_MMS_SUPPORT_TLS stays off), R-GOOSE, R-SMV and the SNTP client (all need mbedTLS or are out of scope). Upstream unit tests are not in the release tarball, so the upstream examples are run as the test suite (scripts/guest/selftest.sh).
- 2026-12-11: Fix the upstream examples' printf("%s", NULL) (patch 0004) instead of working around it. glibc prints "(null)" but QNX libc crashes, and the crash made two QNX servers die.
- 2026-12-11: Capture MMS with QEMU filter-dump on the guest NIC (no root; host dumpcap has no capture rights). The evidence pcap keeps only tcp/102.
- 2026-12-11: GitHub repo ayaanabbasraza5/qnx-iec61850 is the remote. Its initial commit (GPL-3.0 LICENSE, README) was merged into our history; LICENSE is kept byte-identical so GitHub shows GPL-3.0. Commit identity uses the GitHub noreply address. Push at each working milestone.
- 2026-12-11: GOOSE on QNX uses the upstream BSD BPF Ethernet HAL with two fixes (patches 0005, 0006) instead of a new QNX-specific HAL. The BPF filter fix (802.1Q tagged frames) applies to all BSDs, so it is an upstream candidate.
- 2026-12-11: Two-guest GOOSE network is `-netdev socket,mcast=230.0.0.1:12345,localaddr=127.0.0.1` (no root, more guests can join later). Guest B boots the same kernel image from a copy of guest A's disk ($WORK/vm-b); 1 GB RAM each.
- 2026-12-11: The committed GOOSE pcap is the capture of guest B's NIC (what the subscriber received). filter-dump on guest A records every frame twice, because the host multicast socket loops A's own frames back to A.
- 2026-12-11: The upstream GOOSE publisher example never changes state, so stNum never moves. We added our own small demo programs (apps/goose-demo) that send two state changes with the 8-1 repeat pattern and check stNum/sqNum on receipt. They are test tools, not the relay application.
- 2026-12-11: Writing style rule added to CLAUDE.md (plain, factual, no marketing words; state what is not done or not tested).
