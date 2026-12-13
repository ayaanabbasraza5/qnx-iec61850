[Project page](https://ayaanabbasraza5.github.io/qnx-iec61850/) | [Source on GitHub](https://github.com/ayaanabbasraza5/qnx-iec61850)

# Threat model

## Scope

Two QNX 8.0 guests in QEMU on one host. Guest A runs goose_guard and the
relay; guest B runs goose_guard and the breaker. GOOSE travels on a QEMU
socket network (UDP multicast on 127.0.0.1); MMS reaches each guest through a
forwarded TCP port. The host plays the engineering workstation (mmsctl) and,
in the tests, the attacker (scripts/inject/goose_inject.py).

The list under the table maps each control to the idea it follows in
IEC 62351 (security for IEC 61850 protocols) or IEC 62443 (security for
industrial automation and control systems). "Maps to" means the control
follows that idea. It does not mean the project meets the standard; no part
of it claims compliance. The requirement IDs (CR, SM, SI, SVV) come from
public summaries. The texts of IEC 62351 and IEC 62443 were not available, so
the IDs were not checked against them.

Assets: the trip signal (it must arrive, and only when real), the breaker
position, the relay settings, and the integrity of the evidence.

Images: the development image is used by the tests; the hardened images
(called prod in the scripts) have no login and start everything at boot.

## Threats, controls and gaps

| Threat | What stops it | Evidence | Still open |
|---|---|---|---|
| 1. Someone on the GOOSE network replays a captured trip frame | The breaker and the guard accept only frames whose counters move forward, with a restart rule (stNum 1, sqNum 0, newer t). The breaker also checks the header time t. With `goose_guard -k` the guard drops a frame whose signed t is older than the last accepted one and keeps its replay state over a guard restart and a reboot | [`evidence/replay-before.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/replay-before.txt) (historical: programs from before the fix), [`evidence/replay-after.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/replay-after.txt), [`evidence/auth-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/auth-test.txt) | Without `-k` the guard does not check t: after a publisher restart only the breaker's t check stops an old frame with a higher stNum (not tested with a restarted breaker). With `-k`, frames of the last state before a reboot can be replayed until the publisher's next new frame |
| 2. Someone on the GOOSE network forges a trip with higher counters | With `goose_guard -k` (default in the hardened images): an HMAC-SHA256 value on every frame; unsigned or altered frames are dropped before the replay check. Without `-k` (default on the development image): nothing stops it | [`evidence/auth-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/auth-test.txt) (off and on), [`evidence/replay-after.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/replay-after.txt) (off), [`evidence/auth-on/replay-after.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/auth-on/replay-after.txt) (on), [`evidence/prod-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/prod-test.txt) (hardened images) | One shared group key; no key rotation and no key server; the key is protected by uid and file mode only; the layout is not confirmed against the standard ([`docs/GOOSE_AUTH.md`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/docs/GOOSE_AUTH.md), section 7) |
| 3. Someone sends malformed, truncated or oversized frames | The guard's bounds-checked header parser drops them (rxMalformed); the library checks lengths. The library is fuzzed, and the guard's parser is tested with random mutations | [`evidence/replay-after.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/replay-after.txt), [`evidence/fuzz-summary.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/fuzz-summary.txt), [`scripts/host-tests.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/host-tests.sh) | Fuzzing ran five upstream targets for a limited number of runs; no formal proof |
| 4. Someone floods the GOOSE network | Send side: a rate limit per uid in the guard. Receive side: malformed and old frames are dropped; with `-k` also a receive allowlist and a receive rate limit before the HMAC | [`evidence/replay-after.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/replay-after.txt), [`evidence/auth-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/auth-test.txt) | Without `-k` no receive rate limit. With `-k` a flood on the allowed APPID uses up the real relay's receive tokens. The guard drains BPF in one loop at the trip priority, so a sustained flood could delay client writes (tested with a burst only). With all 32 APPID slots in use, frames for a new APPID are not tracked by the replay check |
| 5. A local program on a guest sends fake GOOSE | `/dev/goose` allowlist per uid, APPID and destination; a security type per program; `mount_point` ACLs | [`evidence/secpol-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/secpol-test.txt), [`evidence/replay-after.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/replay-after.txt) | On the development image a root login (`user_root_t`) can still open `/dev/bpf` |
| 6. A local program reads or writes the raw network (`/dev/bpf`) | Of the demo's programs only goose_guard may open `/dev/bpf`; the image's DHCP client keeps its default access; `intruder_t` is refused even as root | [`evidence/secpol-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/secpol-test.txt) | Same as 5. `/dev/netmap`, `/dev/tap` and `/dev/tun` were not probed |
| 7. A network client changes relay settings, injects a test current or operates the breaker | ACSE password on both MMS servers; settings and the SimA test input read-only outside test mode; breaker select-before-operate with enhanced security | [`evidence/access-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/access-test.txt), [`evidence/prod-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/prod-test.txt) | One shared password, no roles, no lockout after failed attempts |
| 8. Someone listens on the MMS connection | Nothing: no TLS | none | Password and values cross the network in clear text |
| 9. Test or commissioning data is taken as real | The breaker refuses simulation-flagged frames outside test mode, a wrong confRev, data set or members; ndsCom raises the alarm | [`evidence/replay-after.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/replay-after.txt) | The breaker's own test mode (`-T`) is not tested end to end |
| 10. GOOSE is lost or delayed (fault, cable, attack) | TAL supervision in the breaker: alarm in slog2 and in LGOS1 over MMS | [`evidence/goose-alarm.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/goose-alarm.txt), [`evidence/supervise-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/supervise-test.txt) | Alarm only; no fallback protection |
| 11. A program crashes, is killed or (goose_guard) hangs | slm restarts the guard, relay and breaker; relay and breaker reopen `/dev/goose`; server-monitor kills a guard that leaves an unblock request unanswered for 500 ms, then slm restarts it | [`evidence/supervise-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/supervise-test.txt), [`evidence/selfheal.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/selfheal.txt), [`evidence/demo-run.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/demo-run.txt) | A hung relay or breaker is not restarted (only the lost-GOOSE alarm shows it); a guard stuck outside a message handler is not detected; nothing restarts slm; no hardware watchdog |
| 12. Someone logs in to the device | Hardened images: no sshd, qconn or console shell. Development image: root only, random password, ssh with a key only | [`evidence/prod-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/prod-test.txt), [`evidence/secpol-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/secpol-test.txt) | Root login over ssh with a key on the development image |
| 13. Upstream source is changed in transit | Pinned archive with SHA-256; the fallback clone checks the tag's commit | [`scripts/fetch-upstream.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/fetch-upstream.sh) | Upstream signs nothing, so a compromised upstream release would not be noticed |
| 14. Secrets end up in the public repository | gitleaks over the whole history, locally and in CI | [`evidence/secret-scan.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/secret-scan.txt) | gitleaks finds known secret patterns only |
| 15. Memory-safety bugs in the project's code are exploited | Bounds-checked parsing, ASan/UBSan tests, static analysis, FORTIFY, stack canaries, PIE, full RELRO, NX | [`evidence/static-check.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/static-check.txt), [`evidence/hardening.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/hardening.txt), [`evidence/fuzz-summary.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/fuzz-summary.txt) | Beyond the project's eight patches the library is used as it is; it was not audited |

Maps to (the idea each control follows):

1. IEC 62351-6 replay protection; with `-k`, the idea of its authentication.
2. IEC 62351-6 message authentication; pre-shared key, no key management.
3. IEC 62443-4-2 CR 3.5 input validation; IEC 62443-4-1 SVV-3 robustness testing.
4. IEC 62443-4-2 CR 7.1 denial-of-service protection.
5. IEC 62443-4-2 CR 2.1 authorization enforcement (least privilege).
6. IEC 62443-4-2 CR 2.1; CR 7.7 least functionality.
7. IEC 62351-4 (the authentication part only); IEC 62443-4-2 CR 1.1, CR 1.2
   identification and authentication.
8. IEC 62351-4 TLS (not built).
9. IEC 61850-7-4 LGOS supervision; IEC 61850-8-1 simulation flag.
10. IEC 61850 GOOSE supervision.
11. IEC 62443-4-2 CR 7.4 recovery and reconstitution.
12. IEC 62443-4-2 CR 1.1, CR 7.7.
13. IEC 62443-4-1 SM-9 and SM-10 (third-party components).
14. IEC 62443-4-1 SM-8 (controls for private keys).
15. IEC 62443-4-1 SI-2 secure coding; SVV-3.

## Open items

- MMS over TLS (IEC 62351-4): not built. The library supports TLS with
  mbedTLS, which the project does not fetch or port.
- GOOSE message authentication: `goose_guard -k`, on by default in the
  hardened images, off by default on the development image; one pre-shared
  key; it does not comply with IEC 62351-6 ([`docs/GOOSE_AUTH.md`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/docs/GOOSE_AUTH.md), section 7
  lists the gaps). Key management (IEC 62351-9) and key rotation: not built.
  With it off, threat 2 stays open.
- Root login on the development image: ssh with a key as root. The hardened
  images have no login at all.
- goose_guard ignores an unknown command-line option instead of refusing it.
  The images start the guard with fixed options.

## Out of scope

Not built and not claimed: GOOSE authentication with managed keys, MMS over
TLS, Sampled Values, SCL configuration and PTP time sync.
