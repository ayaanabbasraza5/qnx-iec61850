[Project page](https://ayaanabbasraza5.github.io/qnx-iec61850/) | [Source on GitHub](https://github.com/ayaanabbasraza5/qnx-iec61850)

# GOOSE message authentication in goose_guard

This document describes the optional GOOSE message authentication that
`goose_guard` provides with `-k keyfile`: the frame layout, the algorithm, the
receive order, the code, the tests and the limits. The relay, the breaker and
libiec61850 are not changed by it.

The implementation follows the idea of the IEC 62351-6 security extension for
layer-2 GOOSE. It is not a compliant implementation of IEC 62351-6; the gaps
are in section 7.

## 0. Summary

- `goose_guard -k <keyfile>` turns authentication on. Without `-k` the guard's
  send and receive paths, the bytes on the wire, its log lines and its
  counters are those of a guard without authentication.
- On send, after its existing checks, the guard appends a 56-byte extension
  behind the GOOSE APDU. It holds an HMAC-SHA256 value (32 bytes, not
  truncated) over the frame from the EtherType to the last byte before the
  value.
- On receive the guard runs cheap checks first (header, receive allowlist,
  shape of the extension, receive rate limit), then the HMAC, then the replay
  check. It drops and counts frames that fail and removes the extension, so
  readers of `/dev/goose` get the plain frame.
- The relay, the breaker and libiec61850 never see the extension or the key.
- The replay state survives a guard restart (shared memory) and a reboot
  (a state file protected by an HMAC).
- HMAC comes from the OpenSSL 3.0.22 libcrypto that the QNX SDP ships and that
  is already in the images.
- tshark 4.6.9 still decodes the GOOSE PDU of a signed frame completely and
  shows the extension as a trailer (section 4).
- The hardened images (called prod in the scripts) are built with authentication on; the development
  image and its tests have it off unless `GOOSE_AUTH=1` (section 5.8).

## 1. Frame layout

### 1.1 Bytes on the wire with authentication on

```
dst MAC (6)                         01:0c:cd:01:00:30
src MAC (6)                         set by the guard, as without authentication
802.1Q tag (4)                      81 00, TCI            (as the writer sent it)
EtherType (2)                       88 b8                 <- MAC input starts here
APPID (2)
Length (2)                          8 + APDU length. The extension is NOT counted.
Reserved1 (2)                       high byte: as the writer sent it (bit 15 = simulation)
                                    low byte: extension length in bytes = 56 (0x38)
Reserved2 (2)                       CRC-16 over the 8 bytes EtherType..Reserved1
goosePdu APDU (Length - 8)          unchanged
extension (56)                      starts at offset(APPID) + Length
    30 36                           SEQUENCE, length 54
    a4 34                           [4], length 52
    80 01 01                        version 1
    81 04 00 00 00 00               TimeOfCurrentKey: always 0 (no key management)
    82 01 00                        TimeToNextKey: always 0
    84 04 00 00 00 01               KeyID: always 1
    85 20                           tag, length 32          <- MAC input ends after "85 20"
    <32 bytes>                      the HMAC-SHA256 value
[padding, if any]                   ignored
```

The extension always has the same length and the same first 24 bytes
(`30 36 a4 34 80 01 01 81 04 00 00 00 00 82 01 00 84 04 00 00 00 01 85 20`).
The receiver compares those 24 bytes with the constant; it does not run a
general TLV parser over them.

With authentication off, Reserved1 and Reserved2 stay as the writer sent them
(libiec61850 writes zero) and nothing follows the APDU.

### 1.2 What readers of /dev/goose get

The plain frame: the bytes up to the end of the APDU, Reserved1 low byte set
back to 0 (high byte kept), Reserved2 set back to 0. For a frame the library
built this is the frame the relay wrote, except the source MAC, which the guard
always sets.

### 1.3 Where each item comes from

The layout follows public sources: papers, open code and the Wireshark
dissector (1.4). The texts of IEC 62351-6 and IEC 61850-8-1 were not
available, so each row says where an item comes from and whether it was
checked here. "Source" names the public sources, "Checked here" means a tool
was run or the pinned library source was read, and "Project choice" marks a
decision of this project where the sources give no answer or disagree.

| Item | Source, check or choice |
|---|---|
| Reserved1 and Reserved2 are two 16-bit fields after Length; the top bit of Reserved1 is the simulation bit | Source: [A], [W]. Checked here: tshark 4.6.9 has `goose.reserve1`, `goose.reserve1.s_bit`, `goose.reserve2` and warns when the bit and the PDU's simulation flag differ ([`evidence/goose-auth-tshark.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/goose-auth-tshark.txt), frame 5) |
| The second byte of Reserved1 is the length of the extension in bytes; 0 means no extension | Source: [A], [D]. In [A]'s capture the value (56) is the length of the whole extension, wrappers included |
| Reserved2 is a 16-bit CRC over the first 8 bytes of the EtherType PDU (EtherType, APPID, Length, Reserved1) | Source: [B], [C]. [A] words it differently ("first 8 bytes of the Extension field"), but its own two captures do not fit that wording |
| The CRC is "as per ISO/IEC 13239" | Source: [C], name only |
| The CRC parameters: polynomial 0x1021 reflected, initial value 0xFFFF, final XOR 0xFFFF, stored high byte first (the X.25 frame check sequence; check value 0x906E for "123456789") | Project choice: one reading of that name. No public source gives the parameters or a usable test vector: the two CRC values in [A]'s captures match none of the common CRC-16 variants, and the open implementation [C-code] sends zero |
| The extension sits directly after the APDU | Source: [A] (capture), [C-code] |
| `Length` does not count the extension | Source: the sources disagree; [A]'s capture does not count it, [C-code] counts it. The standard's rule was not found. Project choice, for two reasons checked here: tshark decodes this variant with no message (section 4; its source [W] cuts the frame at `Length`), and libiec61850 ignores bytes after `Length` |
| The extension is a SEQUENCE (`30`) holding `a4` with version, TimeOfCurrentKey, TimeToNextKey, an optional initialisation vector (GMAC only), KeyID and the MAC value, in that order | Source: [A] (capture) and [C-code] agree on the two wrappers and the order |
| The inner tag numbers `80` version, `81` TimeOfCurrentKey, `82` TimeToNextKey, `84` KeyID, `85` MAC value | Source: [A]'s capture only. [C-code] uses other numbers (`8b` to `8f`). Project choice: the numbers of [A] |
| Field values: version 1; TimeOfCurrentKey 0 in 4 bytes; TimeToNextKey 0 in 1 byte; KeyID 1 in 4 bytes | Source: sizes as in [A]'s capture. Project choice: the values, because there is no key server, so the key times mean nothing here and there is only one key |
| HMAC-SHA256 with a 32-byte value | Source: [B] lists HMAC-SHA256-80, -128, -256 and AES-GMAC-64, -128 for IEC 61850-90-5, and [A] says these were proposed for GOOSE. [A]'s capture carries a 32-byte value. Which of them IEC 62351-6:2020 requires was not found. Project choice: the full 32-byte value. No algorithm number is on the wire in either public implementation, so the guard sends none |
| MAC input starts at the EtherType and leaves out the MAC addresses, the 802.1Q tag and the MAC value | Source: [C], [C-code], [D] ([B] says the same of the older signature) |
| MAC input ends after the tag and length bytes of the MAC value, and Reserved2 already holds the CRC | Project choice. [C-code] stops one field earlier (after the KeyID) and has Reserved2 at zero; [A]'s pseudo-code signs the APDU only |
| One pre-shared key from a file | Project choice; the public implementations [A], [C], [E] do the same. The standard expects a key server (group keys through GDOI, IEC 62351-9) [B] |
| Wireshark does not decode a layer-2 GOOSE security extension in any 4.x version looked at | Source: [W]. Checked here: tshark 4.6.9 |

The tag numbers, the CRC parameters and the exact MAC input are not
confirmed, so interoperability with a device that implements the standard is
not expected in either direction.

### 1.4 Public sources

Read on 2026-12-12. None of them is the standard's own text.

- [A] Hussain, Farooq, Ustun: "Analysis and Implementation of Message
  Authentication Code (MAC) Algorithms for GOOSE Message Security", IEEE
  Access, 2019, text and the Wireshark captures in its figures 5 and 6.
  https://ieeexplore.ieee.org/document/8740995/
- [B] Hussain, Ustun, Kalam: overview of IEC 62351 (2007 edition and the 2020
  draft). https://vuir.vu.edu.au/41538/1/Taha_trans_jour.pdf
- [C] Makrakis: arXiv 2612.06511 (cites IEC 62351-6:2020).
  https://arxiv.org/html/2612.06511
- [C-code] A modified copy of libiec61850 that belongs to [C], `goose_publisher.c`.
  https://github.com/georgemakrakis/GOOSE_Security
- [D] Elbez and others, KIT.
  https://publikationen.bibliothek.kit.edu/1000120400/79716470
- [E] "S-GoSV", Energies, 2019 (the older signature layout).
  https://www.mdpi.com/1996-1073/12/13/2536/htm
- [W] Wireshark GOOSE dissector source,
  `epan/dissectors/asn1/goose/packet-goose-template.c` (master, 4.0, 4.4).
  https://gitlab.com/wireshark/wireshark


## 2. Algorithm

- **MAC.** HMAC-SHA256 (RFC 2104 with SHA-256), key 32 bytes.
- **No truncation.** The value is the full 32 bytes. Reasons: the trip frame
  is about 150 bytes and the wire limit is 1518, so the 16 or 22 bytes that a
  shorter value saves buy nothing here; a full value needs no second parameter
  that both sides must agree on; and a shorter value only lowers the work of a
  blind guess. The public descriptions name truncated variants (80 and 128
  bits) next to the full one (1.4), and RFC 2104 section 5 allows truncation
  to no less than half the hash length. The guard uses the full value, which is also
  what the one published HMAC capture shows (`85 20`).
- **What is signed.** One contiguous byte range of the frame as it goes on
  the wire: from the first byte of the EtherType `88 b8` to the last byte
  before the 32-byte value. That is EtherType, APPID, Length, Reserved1
  (simulation bit and extension length), Reserved2 (CRC), the whole APDU, and
  the first 24 bytes of the extension (wrappers, version, key times, KeyID,
  and the tag and length of the value). Not signed: destination MAC, source
  MAC (the guard replaces it), the 802.1Q tag (a switch may add, remove or
  rewrite it), padding after the extension. Because Reserved1 is signed, a
  frame whose simulation bit was flipped is refused even when the CRC is
  recomputed ([`tests/test_goose_auth.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/tests/test_goose_auth.c), [`scripts/auth-test.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/auth-test.sh)).
- **Comparison.** `CRYPTO_memcmp()` from libcrypto over all 32 bytes. No
  early exit, no log line that says which byte differed.
- **Receive order.** With `-k` the guard checks, in this order:
  1. frame size, GOOSE multicast destination and EtherType;
  2. the GOOSE header (bounds-checked parser in `goose_hdr.c`);
  3. the receive allowlist (`-A appid:mac`, like `-W` without the uid);
  4. extension present, CRC, extension length and the 24 fixed bytes;
  5. the receive rate limit (`-q`, a token bucket per `-A` rule, or one for
     all frames without `-A`; default 200 frames/s, burst equal to the rate);
  6. the HMAC;
  7. the replay check;
  8. the extension is removed and the plain frame goes to the readers.
- **Why this order.** Steps 1 to 5 cost no HMAC. A flood of unsigned frames
  or of frames for foreign APPIDs is dropped before the HMAC and does not use
  up the rate-limit tokens of the real relay, because the extension checks
  come before the rate limit. The replay state (per APPID: stNum, sqNum, t)
  and the APPID table are only touched by frames that passed the HMAC, so a
  forged frame without the key can no longer move the state forward and lock
  out the real relay (the gap shown in [`evidence/replay-after.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/replay-after.txt) without
  authentication).
- **What the replay check still does.** A captured signed frame has a valid
  MAC for ever, because the key does not change. Sent again it passes the MAC
  and is then dropped by the replay check as old. Both layers are needed.
- **Replay rule with `-k`.** The header time t is covered by the MAC, so a
  frame whose t is older than the last accepted t for its APPID is dropped as
  old, whatever its counters. Without this rule, after a relay restart
  (stored stNum 1) an old signed trip frame with a higher stNum would pass.
  An authenticated frame with a newer t is taken as a new publisher state;
  this also covers a relay restart whose first frame the guard missed while
  it was itself restarting. There is no time window on t, because t is the
  time of the last state change and does not move during heartbeats. The
  rule is the plain C function `goose_replay_is_new()` in `goose_hdr.c`
  (17 cases in [`tests/test_goose_hdr.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/tests/test_goose_hdr.c)). Without `-k` the guard keeps the
  rule it always had: a frame must move forward (higher stNum, or the same
  stNum and a higher sqNum), with the publisher-restart exception (stNum 1,
  sqNum 0, newer t).
- **Sender's own frames.** On guest A the QEMU socket network loops the
  relay's frames back. They pass the MAC and are dropped as replays, counted
  in rxReplayDropped, as without authentication.
- **Start-up self-test.** Before it attaches `/dev/goose`, a guard started
  with `-k` computes RFC 4231 test case 2 and compares it with the known
  answer. On a mismatch it logs an error and exits. This also makes libcrypto
  do its one-time set-up before the first trip frame.
- **Key id.** At start-up the guard logs the first 4 bytes of
  HMAC-SHA256(key, "goose_guard key id v1") as 8 hex digits. It is not sent on
  the wire. It lets a test see that both guards hold the same key without
  reading the key.

## 3. Crypto code and licence

- **Choice.** OpenSSL 3.0.22 libcrypto as shipped in the QNX SDP 8.0
  (`$QNX_TARGET/usr/include/openssl`, `x86_64/usr/lib/libcrypto.so.3`, also
  present for aarch64le). Functions: `HMAC()` (the one-shot call; not
  deprecated in 3.0, unlike the `HMAC_CTX` calls), `EVP_sha256()`,
  `CRYPTO_memcmp()`, `OPENSSL_cleanse()`. Nothing else from OpenSSL.
- **Already in the images.** `libcrypto.so.3` is in the IFS (`proc/boot`) of
  the development image and both hardened images (sshd and others use it),
  so no file is added to an image.
- **Licence.** OpenSSL 3.x is under the Apache License 2.0 (stated in the
  SDP's own `openssl/hmac.h` and `opensslv.h` headers). The FSF lists Apache
  2.0 as compatible with GPLv3 (not with GPLv2), so a GPLv3 program may link
  to it. No OpenSSL source and no SDP file is copied into the repository; the
  guard links dynamically to the library that is on the target. Recorded in
  [`THIRD_PARTY_NOTICES.md`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/THIRD_PARTY_NOTICES.md) (name, version, licence, "linked from the QNX SDP,
  not distributed by this repository").
- **Checked on the target** ([`evidence/goose-auth-libcrypto.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/goose-auth-libcrypto.txt)): a small test
  program linked to the SDP libcrypto ran on the development image under the
  guard's type and uid (`goose_guard_t`, 1101:1100) with the security policy
  unchanged. `HMAC()` gave the RFC 4231 answer and no security-policy denial
  was logged. No new ability is needed for libcrypto.
- **Host builds.** The unit tests ([`scripts/host-tests.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/host-tests.sh)) run on the Linux
  host and link to the system's `libcrypto.so.3` (`-l:libcrypto.so.3`). A host
  can have that runtime library without the OpenSSL headers, so
  `goose_mac_openssl.c` tests `__has_include(<openssl/hmac.h>)` and, when the
  headers are missing, declares the prototypes of the functions it calls
  itself. gcc and clang (with ASan/UBSan) build and link the tests with these
  declarations. The QNX build uses the SDP's headers.


## 4. tshark

Tool: [`scripts/inject/goose_auth_sample.py`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/inject/goose_auth_sample.py) builds seven frames by hand on the
host and writes [`evidence/goose-auth-sample.pcap`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/goose-auth-sample.pcap); it sends nothing. Result:
[`evidence/goose-auth-tshark.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/goose-auth-tshark.txt) (tshark 4.6.9).

| Frame | Layout | tshark 4.6.9 |
|---|---|---|
| 1 | plain, no authentication | decodes, no message |
| 2 | **the layout used**: extension after the APDU, `Length` does not count it, Reserved1 low byte 56, Reserved2 CRC | GOOSE PDU decodes completely (all header fields, 4 data values). No malformed mark, no expert message. `Reserved 1: 0x0038 (56)`, `Reserved 2` shown as a number. The 56 bytes appear as `Trailer` under the 802.1Q layer (`vlan.trailer`). The extension itself is not decoded |
| 3 | as 2 but `Length` counts the extension | PDU decodes, but expert message "Internal error, zero-byte GOOSE PDU" |
| 4 | as 2 but Reserved1 and Reserved2 zero | decodes, no message, trailer shown |
| 5 | as 2 with bit 15 of Reserved1 set | decodes; expert message "Invalid GOOSE: S bit set and Simulation attribute clear" (tshark compares the bit with the PDU) |
| 6, 7 | wrong key; one APDU byte changed | decode like frame 2 (tshark cannot check a MAC) |

Decision: the layout of frame 2. It is the only signed variant with no
tshark message, and a receiver that knows nothing of the extension (the
library, or a guard without `-k`) reads the frame as a normal GOOSE message.

Two points on reading captures:

- In a frame without an 802.1Q tag the extension is shown as `eth.trailer`,
  and tshark took the last 4 of the 56 bytes for a frame check sequence. The
  relay always sends the tag, so the committed captures show `vlan.trailer`
  with all 56 bytes.
- tshark has fields for an HMAC only in its R-GOOSE (routable GOOSE)
  dissector (`rgoose.hmac`), not for layer-2 GOOSE (`tshark -G fields`).


## 5. Code

### 5.1 Frame functions

[`apps/goose-guard/goose_mac.h`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/apps/goose-guard/goose_mac.h), `goose_mac_openssl.c`: `goose_mac()`
(HMAC-SHA256 with a 32-byte key), `goose_mac_equal()` (CRYPTO_memcmp),
`goose_mac_selftest()` (RFC 4231 test case 2) and `goose_mac_wipe()`
(OPENSSL_cleanse). Header fallback as in section 3.

[`apps/goose-guard/goose_auth.h`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/apps/goose-guard/goose_auth.h), `goose_auth.c` (plain C, no QNX calls, built
on the host too, like `goose_hdr.c`):

- `goose_auth_seal()` adds the extension to a plain frame. Bytes after the
  APDU (Ethernet padding, which `net_probe` and other writers add to short
  frames) are dropped first. It refuses a frame whose Reserved1 low byte or
  Reserved2 is not zero (NOT_PLAIN) or that would grow past the buffer
  (TOO_LONG). It sets Reserved1 low byte to 56, writes the CRC into
  Reserved2, writes the 24 constant bytes after the APDU and the HMAC over the
  signed span (section 2).
- `goose_auth_check()` runs the checks that need no key: header readable,
  extension present, CRC, extension length, extension inside the frame, its
  first 24 bytes. `goose_auth_verify()` adds the HMAC. `goose_auth_strip()`
  removes the extension and sets the Reserved fields back to 0.
  `goose_auth_open()` is verify plus strip.
- Results: OK, MALFORMED, NO_EXT, BAD_EXT, BAD_MAC, NOT_PLAIN, TOO_LONG. On
  any result other than OK the frame is left as it was.
- `goose_auth_key_id()` gives the 4-byte key id of section 2.

[`scripts/inject/goose_auth_sample.py`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/inject/goose_auth_sample.py) (`seal`, `verify`, `crc16`) is the
reference in Python; [`tests/test_goose_auth.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/tests/test_goose_auth.c) checks that the C code gives
the same bytes.

### 5.2 Counters

`goose_dev.h` keeps the existing structures and devctl numbers and adds
`struct goose_auth_stats` with `DCMD_GOOSE_GET_AUTH`: `enabled`, `keyId`,
`txSigned`, `rxAuthOk`, `rxNoExt`, `rxBadExt`, `rxBadMac`, `rxDenied`
(receive allowlist), `rxRateLimited`, `replayStore` and `replayKept` (shared
memory), `stateFile`, `stateLoaded`, `stateSaves`, `stateSaveErrors` (state
file). `goose_top` and `net_probe -s` print one more line with these values
only when authentication is on. `GOOSE_FRAME_MAX` stays 1518, the limit on
the wire; with authentication on, the largest plain frame a writer may send
is 1462 bytes.

### 5.3 Guard options

- `-k keyfile`: authentication on.
- `-A appid:mac` (repeatable): receive allowlist. The APPID must be at most
  0xffff and the destination a GOOSE multicast address `01:0c:cd:01:xx:xx`,
  with nothing after it.
- `-q frames_per_s`: receive rate limit, a whole number from 1 to 100000.
- `-s statefile`: replay state file (section 5.5).
- `-A`, `-q` and `-s` need `-k`, so a guard without `-k` runs exactly the
  receive path without authentication. `-k` with `-U` is refused, because the
  key must be readable by the uid the guard starts with. A bad option value
  gives a message on stderr and exit code 1, before the key is read.
- `-R` (receive replay check off) does not turn authentication off.
- Start-up log with `-k`: `authentication on: HMAC-SHA256, 56-byte
  extension, key id xxxxxxxx`. Drop log lines give the frame length, the
  source MAC, the reason and the count so far (first 10, then every 100th);
  they never print MAC values or key material.

### 5.4 Key file

- 32 random bytes, raw, made at test or build time in
  `$QNX_WORK/goose-auth/goose.key` (umask 077). Never in the repository,
  never printed, never in evidence; [`.gitignore`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/.gitignore) lists `*.key`.
- On a guest: `/data/demo/goose.key`, owner uid 1101 (the guard), group 0,
  mode 400. Not group 1100: the relay and breaker are in that group.
- Loading: `open(O_RDONLY | O_NOFOLLOW)`, then `fstat`: a regular file, owner
  equal to the guard's effective uid, no group or other permission bits, at
  least 32 bytes (the first 32 are the key). Any failure: one log line with
  the reason, exit code 6, `/dev/goose` is not created. The guard never runs
  without authentication when `-k` was given (fail closed; slm retries).
- The key is read once into one static buffer and never logged. It is wiped
  with OPENSSL_cleanse at exit and in a handler for SIGTERM, SIGINT and SIGHUP
  (installed only with `-k`). SIGKILL cannot be handled; then the kernel frees
  the memory.
- With `-k` the guard sets RLIMIT_CORE to 0 before it reads the key, so a
  core file of the guard cannot hold the key (`pidin rlimits` shows "Core
  dump 0 : 0"). On the project's images dumper writes no core file for any process
  (the secure policy refuses it `introspection_get_proc_info()`), so dumper
  honouring the limit could not be shown; its usage text says it keeps to
  RLIMIT_CORE unless started with `-H`, which the images do not use.

### 5.5 Replay state over a guard restart and a reboot

- **Shared memory.** With `-k` the per-APPID replay state lives in the POSIX
  shared memory object `/dev/shmem/goose_guard.replay` (owner uid 1101, mode
  600, checked with `fstat` before use; magic and size checked). It survives
  a guard restart by slm or server-monitor, not a reboot. On any problem the
  guard logs one warning and keeps the state in the process. No security
  policy change was needed.
- **State file (`-s`).** stNum, sqNum and t per APPID in a 620-byte file
  (`goose_state.c`, host test [`tests/test_goose_state.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/tests/test_goose_state.c)): magic, version,
  count, 32 fixed entries, then an HMAC-SHA256 with the guard's key over the
  rest. Default path `/data/demo/guard/replay.state`, in a directory owned by
  uid 1101 with mode 700 (`install_apps` and [`scripts/build-image.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/build-image.sh) make it).
  - Saved only when stNum or t of an APPID changes (not on heartbeats), by a
    writer thread at priority 10: temporary file, fsync, rename. The receive
    path only copies the table under a mutex and does no file I/O.
  - Read at start-up only when the shared memory object is new (after a
    reboot); after a guard restart the shared memory wins. Opened with
    `O_NOFOLLOW` and checked like the key file (regular file, owner the
    guard's uid, no group or other bits, exact size), then the HMAC.
  - Missing file: one info line, empty state. Wrong owner, mode, size or MAC:
    one warning, empty state, `stateFile=3` in the counters. This fails open
    on purpose: whoever can change the file is root or uid 1101 and can read
    the key anyway.
  - A publisher restart (stNum 1, sqNum 0, newer t) is accepted, and so is a
    publisher that kept running while only the subscriber rebooted (same
    stNum, higher sqNum).
  - The save runs in a separate thread after the state change, so a change
    just before a power loss may be missing from the file.

### 5.6 Security policy

- No new ability and no new type. On the development image
  ([`evidence/goose-auth-libcrypto.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/goose-auth-libcrypto.txt)) `goose_guard_t` with uid 1101 loads
  libcrypto and reads the key; uid 1102 (`relay_t`) and uid 1103
  (`breaker_t`) get "Permission denied" on the key file. The hardened
  images start the guard with `-k` under slm at boot with the same policy.
- The key, the shared memory object and the state file are protected by owner
  and mode. The QNX security policy has no rule that limits one file on a
  file system to one type: `relay_t` and `breaker_t` also hold
  `channel_connect:devb_t` (they write log files there).
- The root login of the development image can read the key (root passes the
  file mode). The hardened images have no login.

### 5.7 Injector ([`scripts/inject/goose_inject.py`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/inject/goose_inject.py))

Limited to the project's own QEMU socket network. `--key KEYFILE` seals every frame a
command builds. Commands for the authentication test: `auth-tamper` (one APDU
byte changed after sealing), `auth-badcrc` (Reserved2 changed), `auth-short`
(last 8 bytes cut), `auth-simflip` (simulation bit flipped, CRC recomputed),
`auth-strip` (a captured signed frame with the extension removed), and
`verify KEYFILE PCAP` (the Python check of every frame the C guard signed).
`replay` sends captured bytes as they are.

### 5.8 Build and mode switch

- [`apps/CMakeLists.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/apps/CMakeLists.txt): `goose_guard` links `crypto` (QNX x86_64 and
  aarch64le). The guard binary needs `libcrypto.so.3` to load even without
  `-k`; it is in the IFS of all three images.
- `GOOSE_AUTH=1` in [`scripts/lib-guests.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/lib-guests.sh) adds `-k /data/demo/goose.key -A
  0x3001:01:0c:cd:01:00:30` (and `-s`) to the guard's arguments, also in any
  `slm-a.xml` or `slm-b.xml` being copied, and installs the key. The test
  scripts, [`scripts/test-all.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/test-all.sh) and [`scripts/demo.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/demo.sh) take the same switch;
  [`scripts/auth-test.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/auth-test.sh) always runs both modes itself.
- Hardened images (`scripts/build-image.sh prod-a|prod-b`,
  [`scripts/prod-test.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/prod-test.sh)) are built with authentication on by default;
  `GOOSE_AUTH=0` builds them without it. The development image never holds
  the key, and its tests run without authentication unless `GOOSE_AUTH=1`.
- [`scripts/test-all.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/test-all.sh) with `GOOSE_AUTH=1` writes its evidence to
  [`evidence/auth-on/`](https://github.com/ayaanabbasraza5/qnx-iec61850/tree/main/evidence/auth-on), so [`evidence/`](https://github.com/ayaanabbasraza5/qnx-iec61850/tree/main/evidence) stays the run with authentication off.
- Images built with `GOOSE_AUTH=0` have the same build files and IFS file
  list as images built before authentication was added
  ([`evidence/goose-auth-off-compare.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/goose-auth-off-compare.txt)).

## 6. Tests

The tests print no measured times; every result is pass or fail.

### 6.1 Host unit tests

[`scripts/host-tests.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/host-tests.sh) (gcc and clang, ASan and UBSan; also in CI):

- [`tests/test_goose_auth.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/tests/test_goose_auth.c): the RFC 4231 self-test; CRC check value 0x906E;
  seal then open returns the plain frame; each result code reached; a tagged
  and an untagged frame; the largest frame that still fits and one byte more;
  every single-bit change of a sealed frame from the EtherType to its end is
  refused; the simulation bit flipped (the CRC catches it) and flipped with
  the CRC recomputed (BAD_MAC); and the same sealed bytes as the Python
  reference for a random key.
- [`tests/test_goose_hdr.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/tests/test_goose_hdr.c): 17 cases of the replay rule `goose_replay_is_new()`
  with and without authentication.
- [`tests/test_goose_state.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/tests/test_goose_state.c): the state file format (620 bytes, header,
  entries), encoding and decoding of 0 to 32 entries, another key, a file one
  byte short or long, and every single-bit change of the file refused.

### 6.2 [`scripts/auth-test.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/auth-test.sh) (development image, both guests)

Evidence: [`evidence/auth-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/auth-test.txt) (90 of 90), [`evidence/auth-test.pcap`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/auth-test.pcap)
(guest B's NIC), [`evidence/auth-test-tshark.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/auth-test-tshark.txt). Counters are read with
`net_probe -s` and `goose_top` on guest B.

Part 1, authentication off:
- no authentication line in the logs or the counters; a real trip works;
- the documented gap: a forged trip with higher counters and no key opens the
  breaker;
- every relay frame on the wire has Reserved1 0, Reserved2 0 and no trailer.

Part 2, authentication on:
- both guards log the same key id as the host's copy of the key; the guard
  runs with core file limit 0;
- key file: owner, group, mode and size; reading it as the relay's and the
  breaker's uid and type is refused; seven bad key files (short, group
  readable, owned by root, owned by another uid, readable by others, a
  symbolic link, missing) make the guard exit with code 6; bad `-q` and `-A`
  values make it exit with code 1;
- a real trip works; guard A signed every frame it sent; guard B counted
  authenticated frames and no bad ones;
- the state file and the shared memory object: owner and mode, and read,
  write and unlink refused for the relay's and the breaker's uid and type;
- dropped, each with one log line, breaker closed, replay state unchanged:
  a forged trip without the extension, a forged trip signed with a wrong key,
  the simulation bit flipped with the CRC recomputed, one APDU byte changed,
  the CRC changed, the last 8 bytes cut, the extension stripped; afterwards
  the real relay is not locked out and a real trip works;
- a captured signed trip passes the MAC and is dropped by the replay check,
  also right after a guard restart (state kept in shared memory) and after a
  relay restart (older t);
- four damaged state files (one byte changed, owned by root with mode 600 and
  with mode 644, readable by others) each give one warning and an empty
  state, and the guard writes a good file again;
- 2000 unsigned frames for a foreign APPID are stopped by the receive
  allowlist before any HMAC; a burst of well-formed frames with a wrong MAC
  is partly dropped by the receive rate limit before the HMAC; the APPID table
  lists only the relay's APPID; guard and breaker keep running;
- the stated limit: a forged trip signed with the right key and higher
  counters opens the breaker (anyone with the key can forge);
- mixed modes: a signing publisher and a subscriber guard without `-k` still
  trip (the extension is ignored); a publisher without `-k` and a subscriber
  with `-k`: frames dropped and the breaker raises the lost-GOOSE alarm (fail
  closed).

Part 3, replay state over a reboot:
- guest B rebooted with the relay running, then both guests rebooted: the
  guard loads the state file, a captured old signed trip replayed before any
  relay frame is dropped, and the relay is accepted afterwards.

Wire checks: every relay frame has Reserved1 0x0038 and a 56-byte trailer;
the Python check with the host's key accepts every frame the C guard signed;
tshark decodes every GOOSE PDU with no malformed mark and no expert message.
The trailer count runs with tshark's PRP decoder off, because its trailer
heuristic can take the random last bytes of a MAC value for a PRP trailer.

### 6.3 Hardened images

[`scripts/prod-test.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/prod-test.sh) (authentication on by default), from outside the
guests only: 33 of 33 ([`evidence/prod-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/prod-test.txt)). Both consoles show the same
key id as the host's copy; every relay frame in the capture carries the
extension and the Python check accepts it; a forged unsigned trip does not
open the breaker and a real trip afterwards does; after the trips guest B is
rebooted with the same disk, and its console shows "replay state file
/data/demo/guard/replay.state: 1 APPID(s) loaded", no failed save, the relay
accepted and a new trip working ([`evidence/prod-console-b-reboot.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/prod-console-b-reboot.txt)). The
replay of an old signed trip after a reboot is tested on the development image
only (6.2, part 3).

### 6.4 Full runs

`scripts/test-all.sh 3` with authentication off: 27 of 27
([`evidence/test-all.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/test-all.txt)). `GOOSE_AUTH=1 scripts/test-all.sh 3`: 28 of 28
([`evidence/auth-on/test-all.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/auth-on/test-all.txt)), including [`scripts/auth-test.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/auth-test.sh), the
hardened images and [`scripts/demo.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/demo.sh) 17 of 17. Both include the static
check, the hardening check, the secret scan and the re-decode of the
committed captures.

## 7. Gaps and risks

### 7.1 Gaps against IEC 62351-6

The four main limits, in plain words:

1. **One shared group key.** Both guards use the same 32-byte key for all
   APPIDs, so any holder of the key can sign any GOOSE frame. This is the
   group-key design that public descriptions of IEC 62351-6 give: a receiver
   cannot tell which key holder sent a frame.
2. **No key rotation and no key server.** The key is made once and copied to
   both guests. IEC 62351-9 would add a key server and key distribution; it
   is not built.
3. **Key protected by uid and file mode only.** The key is a file owned by
   the guard's uid with mode 400, because the QEMU guests have no hardware
   security chip to hold it.
4. **Layout not confirmed against the paid standard.** The extension was
   built from public descriptions without the standard's text, so other
   vendors' devices may not accept these frames.

More detail:

- **No key management.** No key distribution protocol and no key lifetime.
  The KeyID field is always 1 and the two key-time fields are always 0.
- **No rotation.** Changing the key means stopping both guards, replacing
  both files and starting them again; frames in between are dropped. A
  captured signed frame stays valid for as long as the key is used.
- **Extension layout not confirmed.** The position after the APDU, the use
  of the two Reserved fields and the order of the fields follow public
  descriptions (1.3). The tag numbers come from one published capture, and
  the CRC parameters and the exact MAC input are project choices.
- **Interoperability not tested** with any other implementation, and none is
  claimed.
- **Not covered by the MAC:** destination and source MAC and the 802.1Q tag.
- **No encryption.** Frames stay readable.
- **Layer-2 GOOSE only.** No Sampled Values, no R-GOOSE.

### 7.2 Risks

- **Key at rest.** The key is a clear file on the data partition, protected
  by owner and mode only. Root on the development image can read it; anyone
  with the disk image file on the host can read it. No hardware key store.
- **Replay after a reboot.** Frames of the very last state before a reboot
  (same stNum and t, a sqNum above the saved one) can be replayed after the
  reboot until the publisher sends its next new frame, because heartbeats are
  not saved. Closing this would need a file write on every heartbeat.
- **Clock dependence.** Acceptance of a restarted publisher depends on its
  clock. After a forged frame signed with the key and carrying a later t, or
  after the relay's clock is set back, the guard refuses the real relay's
  frames as old until the relay's t passes the forged one (recovery in
  section 8).
- **Both ends must change together.** A subscriber guard with `-k` drops
  every frame of a publisher without it, and the breaker raises the
  lost-GOOSE alarm. There is no "check but do not drop" mode.
- **More code in the guard.** The guard links libcrypto, though it calls only
  a few functions. A fault in it sits in the one demo program that opens BPF and
  in the trip path.
- **Receive tokens.** A flood of well-formed frames on the relay's own APPID
  can use up the relay's receive tokens of the rate limit.
- **Work per frame.** Every received frame that passes the cheap checks costs
  one HMAC at the trip priority. `HMAC()` allocates inside libcrypto on each
  call; its worst case was not examined. No times were measured (DECISIONS,
  section 14).
- **Larger frames.** 56 more bytes per frame; a plain frame above 1462 bytes
  is refused with authentication on. The trip frame is far below that.
- **No status over MMS.** The relay and breaker do not know whether
  authentication is on; only the guard's log, `goose_top` and `net_probe`
  show it.

## 8. Recovery after a key-holder forgery or a clock set back

Whoever holds the key can sign a frame with a future t or high counters; the
guard then refuses the real relay's frames as old until the relay's t passes
the forged one. The same happens if the relay's clock is set back. On this
setup the guests take their time from the host at boot, so a host clock
stepped back between two relay boots has the same effect.

Recovery on the subscriber: stop the guard, remove
`/dev/shmem/goose_guard.replay` and the state file
`/data/demo/guard/replay.state`, start the guard again (slm does this when
the guard is killed), then restart the breaker so it forgets its own state
too. [`scripts/auth-test.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/scripts/auth-test.sh) (`reset_b`) does exactly this. To recover from an
accepted forgery it restarts guard B and the breaker, not the relay, because
a restarted relay whose guest clock lags the host would be refused.
