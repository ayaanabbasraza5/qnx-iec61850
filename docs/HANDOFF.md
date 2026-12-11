# Handoff

## Status (2026-12-11)
- **Gate PASSED**: QNX 8.0.0 boots in QEMU 8.2/KVM and runs qcc-built code (`evidence/guest-uname.txt`, `evidence/hello-run.txt`).
- **libiec61850 v1.6.2.1 builds for QNX 8.0 x86_64** with upstream CMake, our toolchain file and 4 small patches (`patches/`). Library + 39 examples (`evidence/qnx-build-summary.txt`, `evidence/qnx-build.log`).
- **Example self-test on QNX: 25/25 pass**, identical to the Linux reference run (`evidence/qnx-selftest.txt`, `evidence/linux-selftest.txt`).
  Covers MMS identify/directory/read/write, data sets, reporting, async client, control, arrays, file services, 6 server variants.
- **Host -> QNX MMS interop works**: Linux-built clients reach the QNX server through 127.0.0.1:10102 -> guest :102. Reads, data set and control all OK (`evidence/mms-demo-client.txt`).
  tshark decodes 68 MMS PDUs (`evidence/mms-demo.pcap`, `evidence/mms-demo-tshark.txt`). tshark 4.2.2 hits its own recursion assert on 9 nested PDUs, some sent by the Linux client too.
- **GOOSE not done yet**: QNX has `/dev/bpf` (io-sock), and the upstream BSD BPF Ethernet layer compiles. At run time it fails to open BPF because it only tries `/dev/bpf0..98` (`evidence/goose-bpf-probe.txt`).

## How to reproduce
    scripts/fetch-upstream.sh             # pinned tarball + sha256, applies patches -> ~/qnx-work/src
    scripts/build-libiec61850.sh host     # Linux build (host clients)
    scripts/build-libiec61850.sh qnx      # QNX cross-build
    scripts/build-image.sh                # once: QNX image
    scripts/start-qemu.sh                 # ssh :2222, MMS :10102
    scripts/deploy-qnx.sh                 # binaries + selftest to /data/iec61850
    ssh ... 'sh /data/iec61850/selftest.sh'
    scripts/mms-demo.sh                   # restarts QEMU with pcap, host->QNX MMS, tshark
    scripts/stop-qemu.sh

## Next steps (GOOSE)
1. Patch `hal/ethernet/bsd/ethernet_bsd.c`: open the cloning `/dev/bpf` first, and fix the non-blocking setup (upstream uses `ioctl(F_GETFL)` and passes a pointer to `F_SETFL`).
2. Re-run `goose_publisher_example` / `goose_subscriber_example` on vtnet0, then check the MAC lookup (getifaddrs AF_LINK) and that BPF writes go out.
3. Two-guest setup: second NIC on each guest via `-netdev socket` (mcast), filter-dump on it, tshark `goose` decode.
4. Relay demo app (publisher = protection relay trip, subscriber = breaker), README, LICENSE (GPLv3).
