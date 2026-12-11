# Patches to libiec61850 v1.6.2.1

Applied in order by `scripts/fetch-upstream.sh` (`patch -p1`).

| Patch | What | Why |
|---|---|---|
| 0001-cmake-add-QNX-platform | `CMAKE_SYSTEM_NAME QNX` selects the BSD HAL (BSD sockets, BPF Ethernet, pthreads); link `socket` + `m` instead of `pthread`/`rt` | QNX has no `linux/*` headers; pthreads/rt are in libc; sockets in libsocket |
| 0002-hal-socket-bsd-use-POLLIN | `POLL_IN` -> `POLLIN` in `pollfd.events` | Upstream bug: `POLL_IN` is a SIGPOLL code that only equals `POLLIN` by chance on Linux/FreeBSD; not defined on QNX |
| 0003-hal-filesystem-QNX-no-d_type | Use `fstatat(dirfd())` for "is directory" on QNX | QNX `struct dirent` has no `d_type` |
| 0004-examples-no-NULL-for-printf-s | Guard `NULL` strings passed to `printf("%s")` in two examples | Undefined behaviour; glibc prints "(null)", QNX libc segfaults (see `evidence/qnx-crash-printf-null.txt`) |

Patches 0002 and 0004 fix upstream bugs and are candidates to send upstream.
