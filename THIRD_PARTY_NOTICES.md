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
clones the tag and checks the commit), and applies the patches from `patches/`.
The patches modify libiec61850 and are distributed under GPLv3 like the library.
The project's own code in this repository is also GPLv3 (`LICENSE`). Files without their own
licence line are covered by `LICENSE`.

The upstream `third_party/` directory (mbedTLS, WinPcap, CMake modules) is not
used: the build has no TLS and targets only QNX and Linux.

## QNX Software Development Platform 8.0

The QNX SDP is not part of this repository and is not redistributed. Building
the QNX binaries and images needs your own SDP installation and licence. Built
images and binaries are not published (see `.gitignore` and
`evidence/qnx-licence-check.txt`).

## OpenSSL libcrypto (optional GOOSE authentication only)

- Project: OpenSSL, version 3.0.22 as shipped in the QNX SDP 8.0
  (`$QNX_TARGET/usr/include/openssl`, `libcrypto.so.3`).
- Licence: Apache License 2.0 (stated in the SDP's OpenSSL headers). The FSF
  licence list says of Apache 2.0: "This is a free software license, compatible
  with version 3 of the GNU GPL" (not with GPLv2; checked 2026-12-12,
  https://www.gnu.org/licenses/license-list.html#apache2).
- Use: `goose_guard` links dynamically to it for HMAC-SHA256
  (`apps/goose-guard/goose_mac_openssl.c`: `HMAC()`, `EVP_sha256()`,
  `CRYPTO_memcmp()`, `OPENSSL_cleanse()`). On the Linux host the unit test
  links to the system's `libcrypto.so.3`.
- Linked from the QNX SDP, not distributed by this repository: no OpenSSL
  source, header or library is in this repository. The library is already in
  the IFS of the QEMU images that `mkqnximage` builds.

## qnx-ports recipe layout

`upstream/qnx-ports/` follows the recipe layout of the qnx-ports project
(https://github.com/qnx-ports/build-files), so that the port can be offered there. Its
top-level `Makefile` is that project's standard recursive Makefile, and `common.mk`, the
per-target Makefiles, the workflow file and the recipe README follow that project's templates.
That repository has no licence file of its own (checked 2026-12-13). These files are build
files for the port only; they are not part of the library or of the programs built here.

## Tools used, not distributed

QEMU, Wireshark/tshark, clang/LLVM (libFuzzer, sanitizers), cppcheck, gitleaks
and Python are used to build and test. None of them is included here.

## Trademarks

QNX and BlackBerry are trademarks of BlackBerry Limited. OpenSSL, IEC and other product and
company names may be trademarks of their owners.

These names are used only to identify the software and standards this project works with.
This project is independent: it is not affiliated with, sponsored by or endorsed by
BlackBerry, QNX, MZ Automation, the IEC or the OpenSSL project.
