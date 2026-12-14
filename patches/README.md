# Patches to libiec61850 v1.6.2.1

Applied in order by `scripts/fetch-upstream.sh` (`patch -p1`).

| Patch | What | Why |
|---|---|---|
| 0001-cmake-add-QNX-platform | `CMAKE_SYSTEM_NAME QNX` selects the BSD HAL (BSD sockets, BPF Ethernet, pthreads); link `socket` + `m` instead of `pthread`/`rt` | QNX has no `linux/*` headers; pthreads/rt are in libc; sockets in libsocket. The test is `CMAKE_SYSTEM_NAME STREQUAL "QNX"`: a toolchain file that sets the variable `QNX` (as the qnx-ports one does) breaks `${CMAKE_SYSTEM_NAME} MATCHES "QNX"` |
| 0002-hal-socket-bsd-use-POLLIN | `POLL_IN` -> `POLLIN` in `pollfd.events` | Upstream bug: `POLL_IN` is a SIGPOLL code that only equals `POLLIN` by chance on Linux/FreeBSD; not defined on QNX |
| 0003-hal-filesystem-QNX-no-d_type | Use `fstatat(dirfd())` for "is directory" on QNX | QNX `struct dirent` has no `d_type` |
| 0004-examples-no-NULL-for-printf-s | Guard `NULL` strings passed to `printf("%s")` in two examples | Undefined behaviour in the upstream example programs: glibc prints "(null)", and on QNX the examples stopped with SIGSEGV (see `evidence/printf-null-example.txt`) |
| 0005-hal-ethernet-bsd-cloning-bpf-and-nonblock | Open the cloning `/dev/bpf` first, keep the `/dev/bpf0..98` fallback; set `O_NONBLOCK` with `fcntl(F_GETFL)` + `fcntl(F_SETFL, flags)`; check `ifa_addr != NULL` before use | QNX io-sock (like FreeBSD) has only `/dev/bpf`; upstream used `ioctl(F_GETFL)` and passed a pointer to `F_SETFL` (see `evidence/goose-bpf-probe.txt`) |
| 0006-hal-ethernet-bsd-bpf-filter-accept-vlan-tagged | BPF EtherType filter also accepts IEEE 802.1Q tagged frames (EtherType at offset 16) | GOOSE is normally VLAN-tagged; the old filter only looked at offset 12 (0x8100) and dropped every tagged GOOSE frame on BSD/QNX |
| 0007-goose-receiver-vlan-priority-and-id | Decode the 802.1Q TCI in `parseGooseMessage()` as priority = bits 15-13 and VLAN ID = bits 11-0 | Upstream bug: `buffer[bufPos + 2] & 0xF8 >> 5` is `& (0xF8 >> 5)` = `& 7` by C precedence, so the reported priority was the low 3 bits of the VID's top nibble (0 for the demo's frames, wire shows 4); the VID mask `& 0x07` dropped bit 11. Found while checking upstream issue #603 (see `docs/DECISIONS.md`). Still present on upstream's development branch (checked 14 December 2026; reported in upstream issue #636) |
| 0008-goose-receiver-reject-empty-apdu | `parseGooseMessage()` refuses a GOOSE Length of 8 (empty APDU) | Bug in the v1.6.2.1 release, found here by fuzzing with the upstream fuzz target `fuzz_goose_subscriber` under ASan: with Length = 8 the frame passes the size check and `parseGoosePayload()` reads the APDU tag one byte past the end of the frame. Upstream had already fixed it on its development branch (commit fefa708, 27 July 2026, a check in `parseGoosePayload()`), but the fix is not in the release. v1.6.2 tried to close this read with `numbytes <= length + headerLength`, which dropped every exact-size frame (upstream #603); v1.6.2.1 has `<` again but not the later check. Regression input: `tests/fuzz-regress/goose-empty-apdu.bin` |

Patches 0002, 0004, 0005, 0006, 0007 and 0008 fix upstream bugs that are not specific to QNX.

Another developer found and fixed the problems that 0002, 0005 and 0006 fix (POLL_IN instead of
POLLIN, the cloning `/dev/bpf` device and non-blocking mode, the BPF filter for VLAN-tagged
frames) independently of this project. Those fixes were public in
[jenzylove/gridtrip](https://github.com/jenzylove/gridtrip) on 8 December 2026, before the
patches here (11 December 2026), and were reported upstream in issue
[#634](https://github.com/mz-automation/libiec61850/issues/634) on 12 December 2026. #634 also
covers a bug in the destination address filter that these patches do not touch.

Upstream status of 0007 and 0008: the VLAN bug fixed by 0007 is reported in upstream issue
[#636](https://github.com/mz-automation/libiec61850/issues/636) (14 December 2026); the read
fixed by 0008 is already fixed on upstream's development branch (fefa708).

0007, 0008 and the `ifa_addr` NULL check from 0005 are also offered to the QNX ports project,
as patches 0008 to 0010 in pull request
[qnx-ports/build-files#382](https://github.com/qnx-ports/build-files/pull/382), which builds on
the libiec61850 port in [#380](https://github.com/qnx-ports/build-files/pull/380).
