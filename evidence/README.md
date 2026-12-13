# Evidence files

Every result in the project's README points to a file here. The files are the output of the
scripts in `scripts/`; each script names the files it writes. Clock times of events are removed
(`scripts/notime.py`), and pcap capture times are set to the frame number. File dates printed by
`ls -l` (date, hour and minute) are left in. Records and scripts made before the rename say
'production image'; it is the hardened image.

## Why there are two folders

`scripts/test-all.sh 3` writes its records to `evidence/` with GOOSE authentication off, the
default of the development image. `GOOSE_AUTH=1 scripts/test-all.sh 3` runs the same steps with
authentication on and writes the same file names to `evidence/auth-on/`. Records that were
made once, outside the full run, are only in `evidence/`. `scripts/auth-test.sh` runs both
modes itself, so `auth-test.txt` covers both.

## Port and build

| File | What it shows |
|---|---|
| `fetch-upstream.log` | upstream v1.6.2.1 downloaded, SHA-256 checked, patches 0001 to 0008 applied |
| `qnx-build.log`, `qnx-build-summary.txt` | the library, the upstream examples and the programs built for QNX x86_64 |
| `aarch64-build.txt`, `aarch64-build.log` | the same source built for QNX aarch64le (compile only) |
| `hello-build.log`, `hello-run.txt`, `guest-uname.txt`, `qemu-boot.log` | first toolchain check: a program built with qcc runs in the QEMU guest |
| `build-image.log` | the development image and the two hardened images (called prod in the scripts) built with mkqnximage |
| `printf-null-example.txt` | undefined behaviour in two upstream example programs, fixed by patch 0004 |

## Library tests

| File | What it shows |
|---|---|
| `qnx-selftest.txt` | the 25-check example test (upstream MMS examples, client against server) on QNX x86_64 |
| `arm-selftest.txt`, `arm-boot.txt` | the same test on QNX aarch64le under qemu-system-aarch64, and that guest's console |
| `linux-selftest.txt`, `linux-baseline-mms.txt` | the same test on Linux, and a Linux MMS server answering a Linux client |
| `fuzz-summary.txt` | five of the seven upstream fuzz targets under ASan and UBSan |

## MMS and GOOSE on QNX

| File | What it shows |
|---|---|
| `mms-demo-client.txt`, `mms-demo-server.txt`, `mms-demo-tshark.txt`, `mms-demo.pcap` | a Linux MMS client against the QNX MMS server, and the decoded capture |
| `goose-bpf-probe.txt` | `/dev/bpf` on QNX io-sock, as the BSD Ethernet HAL uses it |
| `goose-1guest.txt`, `goose-1guest-tshark.txt`, `goose-1guest.pcap` | GOOSE sent and received on one guest |
| `goose-2guest-setup.txt`, `goose-2guest-pub.txt`, `goose-2guest-sub.txt`, `goose-2guest-tshark.txt`, `goose-2guest.pcap` | GOOSE between the two guests |

## Relay, breaker and supervision

| File | What it shows |
|---|---|
| `relay-trip.txt`, `relay-run-relay.txt`, `relay-run-breaker.txt`, `relay-run-slog2.txt`, `relay-run-tshark.txt`, `relay-run.pcap` | a fault trips the relay and the GOOSE trip opens the breaker |
| `trip-priorities.txt` | thread priorities along the trip path |
| `goose-alarm.txt` | the breaker's lost-GOOSE alarm when the relay stops sending |
| `selfheal.txt`, `selfheal-breaker.txt`, `selfheal-slog2.txt`, `selfheal-tshark.txt`, `selfheal.pcap` | slm restarts a killed relay |
| `supervise-test.txt`, `supervise-slog2.txt` | killed programs and a hung guard on both guests, restarted by slm and server-monitor |
| `server-monitor-secpolgen.txt` | the abilities server-monitor needed, found with secpolgenerate |
| `goose-top.txt` | the goose_top view of the guard |
| `soak-test.txt` | the 2-hour soak test; memory figures are not published under the project's no-figures rule ([`docs/DECISIONS.md`](../docs/DECISIONS.md), section 14), and the growth check in `scripts/soak-test.sh` passed |
| `demo-run.txt` | `scripts/demo.sh` |

## Security

| File | What it shows |
|---|---|
| `secpol-test.txt` | the security policy and the negative tests (refused opens and writes) |
| `secpol-generated-a.txt`, `secpol-generated-b.txt` | the rules secpolgenerate recorded on both guests, the start of `policy/secpol.txt` |
| `replay-before.txt`, `replay-before-logs.txt` | historical: a replayed trip opened the breaker with the programs from before the fix, which are not in the repository |
| `replay-after.txt`, `replay-after-logs.txt` | replayed, forged and malformed frames against the current programs |
| `auth-test.txt`, `auth-test-logs.txt`, `auth-test-tshark.txt`, `auth-test.pcap` | GOOSE authentication off and on, restarts and reboots |
| `goose-auth-libcrypto.txt` | the SDP's libcrypto under the guard's type and uid |
| `goose-auth-sample.pcap`, `goose-auth-tshark.txt` | hand-built frames: how tshark decodes each extension layout |
| `goose-auth-off-compare.txt` | images built without authentication have the same build files as before it was added |
| `access-test.txt` | MMS access control |
| `prod-test.txt`, `prod-console-a.txt`, `prod-console-b.txt`, `prod-console-b-reboot.txt`, `prod-tshark.txt`, `prod.pcap` | the hardened images, tested from outside only, including a reboot |
| `static-check.txt` | cppcheck and `-fanalyzer` |
| `hardening.txt` | qchecksec and the fortified libc imports of each binary |
| `secret-scan.txt` | gitleaks over the history and the working tree |

## Full runs and other records

| File | What it shows |
|---|---|
| `test-all.txt` | the pass/fail table of the last tier 3 run (authentication off) |
| `auth-on/test-all.txt` | the same with authentication on |
| `codelab-run.txt` | the codelab run end to end on two fresh guests |
| `qnx-licence-check.txt` | the statement that no timing or benchmark figures are published |

`auth-on/` holds the authentication-on versions of the full-run records listed above.

Both full runs were made at commit 52fbab7. Later commits changed no program logic: in
`apps/`, `policy/` and `patches/` only comments and the patch notes changed, and `cmake/` did
not change. The scripts the full runs use changed only in
comments and in the wording of text they print. Four scripts outside the full runs changed in
what they do: `scripts/soak-test.sh` (planned guard hangs added; `soak-test.txt` was made after
that change), the before-fix mode of `scripts/replay-test.sh` (`replay-before.txt`; the full
runs use its after mode), `scripts/build-demo-data.py` (the web demo's data) and
`scripts/preflight.sh` (a line that reports gitleaks).
