# Threat model

## Scope

Two QNX 8.0 guests in QEMU on one host. Guest A runs goose_guard and the
relay; guest B runs goose_guard and the breaker. GOOSE travels on a QEMU
socket network (UDP multicast on 127.0.0.1); MMS reaches each guest through a
forwarded TCP port. The host plays the engineering workstation (mmsctl) and,
in the tests, the attacker (scripts/inject/goose_inject.py).

The table maps each control to the idea it follows in IEC 62351 (security
for IEC 61850 protocols) or IEC 62443 (security for industrial automation and
control systems). "Maps to" means the control follows that idea. It does not
mean the project meets the standard; no part of it claims compliance. The
requirement IDs (CR, SM, SI, SVV) come from public summaries of the standards;
I did not check them against the paid texts.

Assets: the trip signal (it must arrive, and only when real), the breaker
position, the relay settings, and the integrity of the evidence.

## Threats, controls and gaps

| # | Attacker and what they try | What stops it here | Maps to (idea) | Evidence | Still open |
|---|---|---|---|---|---|
| 1 | Someone on the GOOSE network replays a captured trip frame | The breaker accepts only frames that move forward (higher stNum, or same stNum and higher sqNum) and whose header time t is not older; restart rule for stNum 1, sqNum 0 with a newer t. goose_guard checks stNum and sqNum with the same restart rule. With `goose_guard -k`, t is covered by the MAC and the guard also drops a frame whose t is older than the last accepted one, whatever its counters; any newer t is a new publisher state | IEC 62351-6 replay protection (with `-k`, follows the idea of its authentication) | `evidence/replay-before.txt`, `evidence/replay-after.txt`, `evidence/auth-test.txt` (old signed trip after a relay restart) | Without `-k` the guard does not check t: after a publisher restart an old frame with a higher stNum passes the guard, and only the breaker's t check stops it (not tested for a breaker that restarted too). With `-k` the guard keeps its replay state over a guard restart (shared memory) and over a reboot (state file, `-s`), but frames of the very last state before a reboot can be replayed until the publisher's next new frame |
| 2 | Someone on the GOOSE network forges a trip with higher counters | Production images: on by default (`GOOSE_AUTH=0` builds them without it). Development image: off by default; then nothing stops it, and the forged frame opens the breaker and locks out the real relay. With `goose_guard -k` on both guests: an HMAC-SHA256 value with a pre-shared key on every GOOSE frame; the guard drops frames without a valid value before the replay check, after cheap checks (allowlist, extension shape, receive rate limit) | IEC 62351-6 message authentication (follows the idea; extension layout from public descriptions, not checked against the standard; pre-shared key, no key management) | `evidence/auth-test.txt` (off and on), `evidence/replay-after.txt` (off), `evidence/auth-on/replay-after.txt` (on), `evidence/prod-test.txt` (production images, on) | Off by default on the development image. With it on: (1) one shared group key, so any key holder can sign, as in the group-key design that public descriptions of IEC 62351-6 give; (2) no key rotation and no key server (IEC 62351-9 would add one); (3) the key is protected by uid and file mode only, because the QEMU guests have no hardware security chip; (4) the layout is not confirmed against the paid standard, so other vendors' devices may not accept these frames |
| 3 | Someone sends malformed, truncated or oversized frames | goose_guard's bounds-checked header parser drops them (rxMalformed); the library checks lengths; both fuzzed | IEC 62443-4-2 CR 3.5 input validation; IEC 62443-4-1 SVV-3 robustness testing | `evidence/replay-after.txt`, `evidence/fuzz-summary.txt`, `scripts/host-tests.sh` | Fuzzing covered the upstream targets for a limited number of runs; no formal proof |
| 4 | Someone floods the GOOSE network | Write side: per-uid rate limit in goose_guard. Receive side: only malformed and old frames are dropped; with `goose_guard -k` also a receive allowlist and a receive rate limit before the HMAC | IEC 62443-4-2 CR 7.1 denial-of-service protection | `evidence/replay-after.txt`, `evidence/auth-test.txt` | Without -k no receive-side rate limit; with -k a flood of well-formed frames on the allowed APPID uses up the tokens of the real relay; flood handling not measured (licence: no performance results) |
| 5 | A local program on a guest sends fake GOOSE | /dev/goose allowlist per uid, APPID and destination; secpol types; mount_point permissions | IEC 62443-4-2 CR 2.1 authorization enforcement, least privilege | `evidence/secpol-test.txt`, `evidence/replay-after.txt` | A root login of type user_root_t on the development image can still open /dev/bpf |
| 6 | A local program reads or writes the raw network (/dev/bpf) | Of the demo's programs only goose_guard (its type and uid) may open /dev/bpf; the image's DHCP client keeps its default access; intruder_t refused even as root | IEC 62443-4-2 CR 2.1, CR 7.7 least functionality | `evidence/secpol-test.txt` | Same as 5 |
| 7 | A network client changes relay settings, injects a test current or operates the breaker | ACSE password on both MMS servers; settings and the SimA test input read-only outside test mode (LLN0.Mod = 3); breaker select-before-operate with enhanced security | IEC 62351-4 (authentication part only); IEC 62443-4-2 CR 1.1, CR 1.2 identification and authentication | `evidence/access-test.txt`, `evidence/prod-test.txt` | One shared password, no roles (IEC 62351-8), no lockout after failed attempts |
| 8 | Someone listens on the MMS connection | Nothing: no TLS | IEC 62351-4 TLS (not built) | none | Open. Password and values cross the network in clear text |
| 9 | Accidental test or commissioning data is taken as real | Breaker refuses simulation-flagged frames outside test mode, wrong confRev, wrong data set, wrong members; ndsCom raises the alarm | IEC 61850-7-4 LGOS supervision, IEC 61850-8-1 simulation flag | `evidence/replay-after.txt` | The breaker's own test mode (-T) is not tested end to end |
| 10 | GOOSE is lost or delayed (fault, cable, attack) | TAL supervision in the breaker: alarm in slog2 and LGOS1 over MMS | IEC 61850 GOOSE supervision | `evidence/goose-alarm.txt`, `evidence/supervise-test.txt` | Alarm only; no fallback protection |
| 11 | A program crashes, is killed or (goose_guard) hangs | slm restarts goose_guard, relay and breaker; relay and breaker reopen /dev/goose; server-monitor kills a goose_guard that does not answer an unblock pulse within 500 ms, then slm restarts it | IEC 62443-4-2 CR 7.4 recovery and reconstitution | `evidence/supervise-test.txt`, `evidence/selfheal.txt`, `evidence/demo-run.txt` | A hung relay or breaker is not restarted (only the breaker's lost-GOOSE alarm shows it); a guard stuck outside a message handler is not detected; nothing restarts slm; no hardware watchdog |
| 12 | Someone logs in to the device | Production image: no sshd, qconn or console shell. Development image: root only, random password, ssh with a key only | IEC 62443-4-2 CR 1.1, CR 7.7 | `evidence/prod-test.txt`, `evidence/secpol-test.txt` | Root login over ssh with a key on the development image (open item) |
| 13 | Upstream source is changed in transit | Pinned archive with SHA-256; fallback clone checks the tag's commit | IEC 62443-4-1 SM-9 / SM-10 ideas (third-party components) | `scripts/fetch-upstream.sh` | Upstream signs nothing, so a compromised upstream release would not be noticed |
| 14 | Secrets end up in the public repository | gitleaks over the whole history, locally and in CI | IEC 62443-4-1 SM-8 (controls for private keys) idea | `evidence/secret-scan.txt` | gitleaks finds known secret patterns only; a secret in a form it has no rule for would pass |
| 15 | Memory-safety bugs in the project's code are exploited | Bounds-checked parsing, ASan/UBSan tests, static analysis, FORTIFY, stack canaries, PIE, full RELRO, NX | IEC 62443-4-1 SI-2 secure coding, SVV-3 | `evidence/static-check.txt`, `evidence/hardening.txt`, `evidence/fuzz-summary.txt` | Beyond the project's eight patches the library is used as it is; it was not audited |

## Open items

- MMS over TLS (IEC 62351-4): not built. The library supports TLS with
  mbedTLS, which the project does not fetch or port.
- GOOSE message authentication: `goose_guard -k`, on by default in the
  production images, off by default on the development image;
  one pre-shared key; it does not comply with IEC 62351-6 (docs/GOOSE_AUTH.md
  section 7 lists the gaps). Key management (IEC 62351-9) and key rotation: not built.
  With it off, threat 2 stays open.
- Root login on the development image: ssh with a key as root. The
  production image has no login at all.

## Out of scope

Not built and not claimed: GOOSE authentication with managed keys, MMS over
TLS, Sampled Values, SCL configuration, PTP time sync, a web dashboard, and
comparisons with Linux.
