# Draft pull request to qnx-ports/build-files

Title: `[libiec61850] Add port of libiec61850 v1.6.2.1 (IEC 61850 MMS and GOOSE)`

(The title contains "libiec61850" so the workflow runs on the pull request, as the other
ports' workflows require.)

## Files to add to qnx-ports/build-files

- `ports/libiec61850/Makefile`, `common.mk`, `nto-x86_64-o/Makefile`, `nto-aarch64-le/Makefile`,
  `README.md`, `patches/0001` to `0008` (from this folder)
- `ports/libiec61850/qnx.nto.toolchain.cmake`: a copy of `ports/cJSON/qnx.nto.toolchain.cmake`
  from build-files, unchanged (not kept here; copy it when you open the pull request)
- `.github/workflows/libiec61850.yml` (from this folder)
- one row in the "Port Status" table of the top-level `README.md`:

```text
| [libiec61850](https://github.com/qnx-ports/build-files/blob/main/ports/libiec61850/README.md) | [![Build](https://github.com/qnx-ports/build-files/actions/workflows/libiec61850.yml/badge.svg)](https://github.com/qnx-ports/build-files/actions/workflows/libiec61850.yml) |
```

## Description (paste into the pull request)

This adds build files for libiec61850 v1.6.2.1, the open-source (GPL-3.0) C implementation of
IEC 61850 MMS and GOOSE from MZ Automation (https://github.com/mz-automation/libiec61850).

**How it builds.** Upstream CMake with the usual `qnx.nto.toolchain.cmake`, for
`nto-x86_64-o` and `nto-aarch64-le`. The source is the upstream tag `v1.6.2.1`; there is no
fork. `common.mk` applies the eight patches in `patches/` to `QNX_PROJECT_ROOT` before
configuring and skips a patch that is already applied, so running `make` twice works.

**The patches.**
- 0001: CMake: QNX selects the BSD HAL (BSD sockets, BPF Ethernet, pthreads) and links
  `socket` and `m`. The test is `CMAKE_SYSTEM_NAME STREQUAL "QNX"`; the form upstream uses
  for FreeBSD (`${CMAKE_SYSTEM_NAME} MATCHES ...`) fails with this repository's toolchain
  file, because it sets the variable `QNX` to TRUE and CMake then reads `QNX` as a variable.
- 0002 to 0006: portability fixes in the BSD HAL and two examples (details in the port's
  README). 0005 and 0006 are needed for GOOSE on io-sock.
- 0007, 0008: two bugs in the GOOSE receiver, found during the port (VLAN priority and ID
  masks; a one-byte over-read on an empty APDU). They are being offered to the library's
  maintainers; once they are released upstream, these patches can go.

**Options.** `BUILD_TESTS=OFF` (the release has no unit tests), examples on (they are the
tests), R-GOOSE, R-SMV and the SNTP client off (they need mbedTLS, not built here).

**Tested.**
- `make all` with this recipe for both architectures on a Linux host with QNX SDP 8.0, from a
  clean extract of the v1.6.2.1 release archive: the library and the examples build.
- The same patches and options (with our own toolchain file) are used in
  https://github.com/ayaanabbasraza5/qnx-iec61850, where the library passes a 25-check
  server/client self-test on QNX 8.0 x86_64 and on aarch64le under qemu-system-aarch64, and
  GOOSE runs between two QNX 8.0 guests in QEMU.
- Not tested: the `install` target into an SDP, this workflow on your runners, and the test
  steps in the README exactly as written. No real hardware.

**Licence.** libiec61850 is GPL-3.0. The build files and patches are offered under the same
terms as the rest of this repository; the patches change only upstream files.

PR link for the project README and Devpost, once opened: [TODO]
