# Third-party notices

## libiec61850

- Project: libiec61850, an open-source library for IEC 61850 MMS, GOOSE and SV.
- Upstream: https://github.com/mz-automation/libiec61850
- Copyright: Copyright 2014-2025 Michael Zillgith (as stated in the source files).
- Licence: GNU General Public License version 3 (the COPYING file in the upstream source).
- Version used: release tag `v1.6.2.1`, commit `6e7a603c771d6124cd3cafea7ec38b7e0f2e7aaf`.
- Source archive: `https://github.com/mz-automation/libiec61850/archive/refs/tags/v1.6.2.1.tar.gz`,
  SHA-256 `a0c970b00ccd8dd1145c2a7f5369a58ea0916cc2dbcbcbfe9ba0975e72afb514`.

This repository does not contain the libiec61850 source. `scripts/fetch-upstream.sh`
downloads the archive above, checks its SHA-256 (or, if the archive changes,
clones the tag and checks the commit), and applies our patches from `patches/`.
The patches modify libiec61850 and are distributed under GPLv3 like the library.
Our own code in this repository is also GPLv3 (`LICENSE`).

The upstream `third_party/` directory (mbedTLS, WinPcap, CMake modules) is not
used: we build without TLS and only for QNX and Linux.

## QNX Software Development Platform 8.0

The QNX SDP is not part of this repository and is not redistributed. Building
the QNX binaries and images needs your own SDP installation and licence. Built
images and binaries are not published (see `.gitignore` and
`evidence/qnx-licence-check.txt`).

## Tools used, not distributed

QEMU, Wireshark/tshark, clang/LLVM (libFuzzer, sanitizers), cppcheck, gitleaks
and Python are used to build and test. None of them is included here.
