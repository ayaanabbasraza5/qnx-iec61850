# Optional GOOSE message authentication: design

Demonstration only. Not for use in a real substation or any safety-related system.

Status: built and merged into `main` (2026-12-12). Sections 1 to 7 are the
design as written before the build; text there that no longer holds is
marked "Superseded" and points to section 8. Section 8 lists where the build
differs from the design (two independent reviews) and where the results are.
The relay, breaker and library did not change.

This design follows the idea of the IEC 62351-6 security extension for
layer-2 GOOSE. It does not comply with IEC 62351-6 and must never be described
that way. The gaps are in section 7.

## 0. Summary

- `goose_guard -k <keyfile>` turns authentication on. Without `-k` the guard
  runs the code that is on `main` today, byte for byte on the wire and towards
  its readers.
- On send, after the existing checks, the guard appends a 56-byte extension
  behind the GOOSE APDU. It holds an HMAC-SHA256 value (32 bytes, not
  truncated) over the frame from the EtherType to the last byte before the
  value.
- On receive the guard checks the extension, drops and counts frames that
  fail, and removes the extension so readers get the plain frame.
  Superseded: the design put this before the header parser; the built order
  (header parse, allowlist, extension, rate limit, MAC, replay check) is in
  section 8.
- The relay, the breaker and libiec61850 do not change. They never see the
  extension or the key.
- HMAC comes from the OpenSSL 3.0.22 libcrypto that the QNX SDP ships and that
  is already in the images.
- tshark 4.6.9 still decodes the GOOSE PDU of a signed frame completely and
  shows the extension as a trailer (section 4).

## 1. Frame layout

### 1.1 Bytes on the wire with authentication on

```
dst MAC (6)                         01:0c:cd:01:00:30
src MAC (6)                         set by the guard, as today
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
built this is the frame the relay wrote, except the source MAC, as on `main`.

### 1.3 What was verified, and what is our own choice

We have not read IEC 62351-6 or IEC 61850-8-1; both are sold, not public.
"Public source" below means papers, open code and the Wireshark source (1.4).
"Checked here" means we ran a tool or read the pinned library source.

| Item | Status |
|---|---|
| Reserved1 and Reserved2 are two 16-bit fields after Length; the top bit of Reserved1 is the simulation bit | Public source [A], [W]. Checked here: tshark 4.6.9 has `goose.reserve1`, `goose.reserve1.s_bit`, `goose.reserve2` and warns when the bit and the PDU's simulation flag differ (`evidence/goose-auth-tshark.txt`, frame 5) |
| The second byte of Reserved1 is the length of the extension in bytes; 0 means no extension | Public source [A], [D]. In [A]'s capture the value (56) is the length of the whole extension, wrappers included |
| Reserved2 is a 16-bit CRC over the first 8 bytes of the EtherType PDU (EtherType, APPID, Length, Reserved1) | Public source [B], [C]. [A] words it differently ("first 8 bytes of the Extension field"), but its own two captures do not fit that wording |
| The CRC is "as per ISO/IEC 13239" | Public source [C], name only |
| The CRC parameters: polynomial 0x1021 reflected, initial value 0xFFFF, final XOR 0xFFFF, stored high byte first (the X.25 frame check sequence; check value 0x906E for "123456789") | Our own reading of that name. No public source gives the parameters or a usable test vector: the two CRC values in [A]'s captures match none of the common CRC-16 variants, and the open implementation [C-code] sends zero |
| The extension sits directly after the APDU | Public source [A] (capture), [C-code] |
| `Length` does not count the extension | Public sources disagree: [A]'s capture does not count it, [C-code] counts it. The standard's rule was not found. Our choice, for two reasons checked here: tshark decodes this variant with no message (section 4; its source [W] cuts the frame at `Length`), and libiec61850 ignores bytes after `Length` |
| The extension is a SEQUENCE (`30`) holding `a4` with version, TimeOfCurrentKey, TimeToNextKey, an optional initialisation vector (GMAC only), KeyID and the MAC value, in that order | Public source [A] (capture) and [C-code] agree on the two wrappers and the order |
| The inner tag numbers `80` version, `81` TimeOfCurrentKey, `82` TimeToNextKey, `84` KeyID, `85` MAC value | From [A]'s capture only. [C-code] uses other numbers (`8b` to `8f`). Not checked against the standard; treat as our choice |
| Field values: version 1; TimeOfCurrentKey 0 in 4 bytes; TimeToNextKey 0 in 1 byte; KeyID 1 in 4 bytes | Sizes as in [A]'s capture. The values are our own: we have no key server, so the key times mean nothing here and there is only one key |
| HMAC-SHA256 with a 32-byte value | Public source [B] lists HMAC-SHA256-80, -128, -256 and AES-GMAC-64, -128 for IEC 61850-90-5, and [A] says these were proposed for GOOSE. [A]'s capture carries a 32-byte value. Which of them IEC 62351-6:2020 requires was not found. No algorithm number is on the wire in either public implementation, so we send none |
| MAC input starts at the EtherType and leaves out the MAC addresses, the 802.1Q tag and the MAC value | Public source [C], [C-code], [D] ([B] says the same of the older signature) |
| MAC input ends after the tag and length bytes of the MAC value, and Reserved2 already holds the CRC | Our own choice. [C-code] stops one field earlier (after the KeyID) and has Reserved2 at zero; [A]'s pseudo-code signs the APDU only |
| One pre-shared key from a file | Our own choice; the public implementations [A], [C], [E] do the same. The standard expects a key server (group keys through GDOI, IEC 62351-9) [B] |
| Wireshark does not decode a layer-2 GOOSE security extension in any 4.x version looked at | Public source [W]; checked here with tshark 4.6.9 |

Because the tag numbers, the CRC parameters and the exact MAC input are not
confirmed, a frame from this design must be expected to fail against a device
that implements the standard, and the other way round.

### 1.4 Public sources

Read on 2026-12-12. None of them is the standard's own text.

- [A] Hussain, Farooq, Ustun: "Analysis and Implementation of Message
  Authentication Code (MAC) Algorithms for GOOSE Message Security", IEEE
  Access, 2019, text and the Wireshark captures in its figures 5 and 6.
  https://ieeexplore.ieee.org/document/8740995/
- [B] Hussain, Ustun, Kalam: review of IEC 62351 (2007 edition and the 2020
  draft). https://vuir.vu.edu.au/41538/1/Taha_trans_jour.pdf
- [C] Makrakis: arXiv 2612.06511 (cites IEC 62351-6:2020).
  https://arxiv.org/html/2612.06511
- [C-code] The libiec61850 fork that belongs to [C], `goose_publisher.c`.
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
  to no less than half the hash length. We use the full value, which is also
  what the one published HMAC capture shows (`85 20`).
- **What is signed.** One contiguous byte range of the frame as it goes on
  the wire: from the first byte of the EtherType `88 b8` to the last byte
  before the 32-byte value. That is EtherType, APPID, Length, Reserved1
  (simulation bit and extension length), Reserved2 (CRC), the whole APDU, and
  the first 24 bytes of the extension (wrappers, version, key times, KeyID,
  and the tag and length of the value). Not signed:
  destination MAC, source MAC (the guard replaces it), the 802.1Q tag (a
  switch may add, remove or rewrite it), padding after the extension.
- **Comparison.** `CRYPTO_memcmp()` from libcrypto over all 32 bytes. No
  early exit, no log line that says which byte differed.
- **Order on receive.** Fixed header readable, extension present, CRC, shape
  of the extension, HMAC, strip, and only then the existing header parser and
  replay check (`rxAccept()`). Verify first, then replay.
- **Why that order matters.** The replay state (`seen[]`, per APPID: stNum,
  sqNum, t) is only touched by frames that passed the MAC. Today a forged
  frame with higher counters moves that state forward and locks out the real
  relay (`evidence/replay-after.txt`, EXPECTED GAP). With the MAC first, a
  frame without the key never reaches the state. A side effect: unsigned
  frames with made-up APPIDs can no longer fill the 32-entry APPID table.
- **What the replay check still does.** A captured signed frame has a valid
  MAC for ever, because the key does not change. Sent again it passes the MAC
  and is then dropped by the replay check as old. Both layers are needed, and
  the test plan has a case for exactly this.
- **Sender's own frames.** On guest A the QEMU socket network loops the
  relay's frames back. They pass the MAC and are dropped as replays, counted
  in rxReplayDropped as on `main`.
- **Start-up self-test.** Before it attaches /dev/goose, a guard started with
  `-k` computes RFC 4231 test case 2 and compares it with the known answer. On
  a mismatch it logs an error and exits. This also makes libcrypto do its
  one-time set-up before the first trip frame.
- **Key id.** At start-up the guard logs the first 4 bytes of
  HMAC-SHA256(key, "goose_guard key id v1") as 8 hex digits. It is not sent on
  the wire. It lets a test see that both guards hold the same key without
  reading the key.

## 3. Crypto code and licence

- **Choice.** OpenSSL 3.0.22 libcrypto as shipped in the QNX SDP 8.0
  (`$QNX_TARGET/usr/include/openssl`, `x86_64/usr/lib/libcrypto.so.3`, also
  present for aarch64le). Functions: `HMAC()` (the one-shot call; not
  deprecated in 3.0, unlike the `HMAC_CTX` calls), `EVP_sha256()`,
  `CRYPTO_memcmp()`. Nothing else from OpenSSL.
- **Already in the images.** `libcrypto.so.3` is in the IFS (`proc/boot`) of
  the development image and both production images (sshd and others use it),
  so no file is added to an image.
- **Licence.** OpenSSL 3.x is under the Apache License 2.0 (stated in the
  SDP's own `openssl/hmac.h` and `opensslv.h` headers). The FSF lists Apache
  2.0 as compatible with GPLv3 (not with GPLv2), so a GPLv3 program may link
  to it. We copy no OpenSSL source and no SDP file into the repository; the
  guard links dynamically to the library that is on the target. The builder
  adds this to `THIRD_PARTY_NOTICES.md` (name, version, licence, "linked from
  the QNX SDP, not distributed by this repository").
- **Checked on the target** (`evidence/goose-auth-libcrypto.txt`): a throwaway
  program linked to the SDP libcrypto ran on the development image under the
  guard's type and uid (`goose_guard_t`, 1101:1100) with the policy of `main`
  unchanged. `HMAC()` gave the RFC 4231 answer and no security-policy denial
  was logged. No new ability is needed for libcrypto.
- **Host tests.** This host has the OpenSSL 3 runtime library but no headers,
  and installing them needs sudo. Checked: gcc and clang (with ASan/UBSan)
  link with `-l:libcrypto.so.3` when the three prototypes are declared by
  hand. `goose_mac_openssl.c` therefore uses
  `#if __has_include(<openssl/hmac.h>)` and falls back to its own three
  prototypes. CI (Ubuntu) has the same runtime library.
- **Fallback if libcrypto turns out to be a problem in the guard**: a small
  self-contained SHA-256 and HMAC (for example the RFC 6234 reference code,
  BSD-style licence, GPLv3-compatible) behind the same two functions of
  `goose_mac.h`. Not needed as far as the check above shows.

## 4. tshark

Tool: `scripts/inject/goose_auth_sample.py` builds seven frames by hand on the
host and writes `evidence/goose-auth-sample.pcap`; it sends nothing. Result:
`evidence/goose-auth-tshark.txt` (tshark 4.6.9).

| Frame | Layout | tshark 4.6.9 |
|---|---|---|
| 1 | plain, as on `main` | decodes, no message |
| 2 | **the design**: extension after the APDU, `Length` does not count it, Reserved1 low byte 56, Reserved2 CRC | GOOSE PDU decodes completely (all header fields, 4 data values). No malformed mark, no expert message. `Reserved 1: 0x0038 (56)`, `Reserved 2` shown as a number. The 56 bytes appear as `Trailer` under the 802.1Q layer (`vlan.trailer`). The extension itself is not decoded |
| 3 | as 2 but `Length` counts the extension | PDU decodes, but expert message "Internal error, zero-byte GOOSE PDU" |
| 4 | as 2 but Reserved1 and Reserved2 zero | decodes, no message, trailer shown |
| 5 | as 2 with bit 15 of Reserved1 set | decodes; expert message "Invalid GOOSE: S bit set and Simulation attribute clear" (tshark compares the bit with the PDU) |
| 6, 7 | wrong key; one APDU byte changed | decode like frame 2 (tshark cannot check a MAC) |

Decision: the placement of frame 2. It is the only signed variant with no
tshark message, and a receiver that knows nothing of the extension (the
library, or a guard without `-k`) reads the frame as a normal GOOSE message.

Two notes for whoever reads captures:

- In a frame without an 802.1Q tag the extension is shown as `eth.trailer`,
  and tshark took the last 4 of the 56 bytes for a frame check sequence. Our
  relay always sends the tag, so the committed captures show `vlan.trailer`
  with all 56 bytes.
- tshark has fields for an HMAC only in its R-GOOSE (routable GOOSE)
  dissector (`rgoose.hmac`), not for layer-2 GOOSE (`tshark -G fields`).

## 5. Build plan

Work on branch `goose-auth` only. Do the steps in order; build and run the
host tests after steps 1 to 3, and the off-mode check of 5.9 before going on.

### 5.1 New files

`apps/goose-guard/goose_mac.h`, `apps/goose-guard/goose_mac_openssl.c`

```c
#define GOOSE_MAC_LEN 32
#define GOOSE_KEY_LEN 32
/* HMAC-SHA256 of d[0..n) with a 32-byte key. Returns 0, or -1 on failure. */
int goose_mac(const uint8_t key[GOOSE_KEY_LEN], const uint8_t* d, size_t n, uint8_t out[GOOSE_MAC_LEN]);
/* 1 if a[0..n) equals b[0..n); the time does not depend on where they differ. */
int goose_mac_equal(const uint8_t* a, const uint8_t* b, size_t n);
/* RFC 4231 test case 2 against its known answer. Returns 0 if it matches. */
int goose_mac_selftest(void);
```

Implementation: `HMAC(EVP_sha256(), key, 32, d, n, out, &len)` and check
`len == 32`; `CRYPTO_memcmp`. Header fallback as in section 3.

`apps/goose-guard/goose_auth.h`, `apps/goose-guard/goose_auth.c` (plain C, no
QNX calls, built on the host too, like `goose_hdr.c`)

```c
#define GOOSE_AUTH_EXT_LEN 56
#define GOOSE_AUTH_HEAD_LEN 24   /* extension bytes before the MAC value */
enum goose_auth_result {
    GOOSE_AUTH_OK = 0,
    GOOSE_AUTH_MALFORMED,   /* fixed header not readable, or Length outside the frame */
    GOOSE_AUTH_NO_EXT,      /* Reserved1 low byte is 0 */
    GOOSE_AUTH_BAD_EXT,     /* CRC wrong, length not 56, extension outside the frame, first 24 bytes not as expected */
    GOOSE_AUTH_BAD_MAC,     /* HMAC value does not match */
    GOOSE_AUTH_NOT_PLAIN,   /* seal: bytes after the APDU, or Reserved1 low byte / Reserved2 not zero */
    GOOSE_AUTH_TOO_LONG     /* seal: frame + 56 would be longer than max */
};
uint16_t goose_auth_crc16(const uint8_t* p, size_t n);
/* Add the extension to the plain frame in f[0..*n); f has room for max bytes. */
enum goose_auth_result goose_auth_seal(uint8_t* f, size_t* n, size_t max, const uint8_t key[32]);
/* Check the extension of f[0..*n) and remove it in place; *n becomes the plain length. */
enum goose_auth_result goose_auth_open(uint8_t* f, size_t* n, const uint8_t key[32]);
/* First 4 bytes of HMAC-SHA256(key, "goose_guard key id v1"). */
int goose_auth_key_id(const uint8_t key[32], uint8_t id[4]);
```

`goose_auth_seal` exactly:

1. `e` = offset of `88 b8` (12, or 16 after `81 00`); `a = e + 2`. Need
   `*n >= a + 8`, else MALFORMED.
2. `L` = Length field. Need `L >= 8` and `*n == a + L`; Reserved1 low byte
   (`f[a+5]`) and Reserved2 (`f[a+6]`, `f[a+7]`) must be 0. Else NOT_PLAIN.
3. Need `*n + 56 <= max`, else TOO_LONG.
4. `f[a+5] = 56`. CRC over `f[e .. a+6)` (8 bytes), stored big-endian in
   `f[a+6]`, `f[a+7]`.
5. Write the 24 constant bytes of 1.1 at `f + a + L`.
6. HMAC over `f[e .. a + L + 24)`, written at `f + a + L + 24`.
7. `*n += 56`.

`goose_auth_open` exactly:

1. `e`, `a` as above; need `*n >= a + 8`; `L >= 8` and `a + L <= *n`. Else
   MALFORMED.
2. `x = f[a+5]`. If `x == 0`: NO_EXT.
3. CRC over `f[e .. a+6)` must equal Reserved2; `x` must be 56;
   `a + L + 56 <= *n`; the 24 bytes at `f + a + L` must equal the constant.
   Else BAD_EXT.
4. HMAC over `f[e .. a + L + 24)`; compare with `goose_mac_equal`. Else
   BAD_MAC. If `goose_mac` itself fails, also BAD_MAC.
5. `f[a+5] = 0; f[a+6] = 0; f[a+7] = 0; *n = a + L;` return OK.

On any result other than OK the frame bytes are left as they were.
`scripts/inject/goose_auth_sample.py` (`seal`, `verify`, `crc16`) is the
reference: the C code must give the same bytes.

`tests/test_goose_auth.c` (host, gcc and clang with ASan/UBSan, run by
`scripts/host-tests.sh`): the RFC 4231 self-test; CRC check value 0x906E;
seal then open returns the first frame; each result code reached by one
input; a tagged and an untagged frame; a frame of the largest size that still
fits and one byte more; every single-bit change of a sealed frame from the
EtherType to its end gives a result other than OK (dst/src/VLAN bits are
expected to pass); and the cross-check with Python: the script makes a random
key in `$QNX_WORK/goose-auth/unit.key`, runs
`goose_auth_sample.py vector KEY`, and the C test must produce the same
`sealed` bytes from the `plain` bytes and open them back.

### 5.2 `goose_dev.h`

Leave `struct goose_stats`, `struct goose_appids` and the four existing
devctl numbers untouched (their numbers encode the struct size, and
`net_probe`, `goose_top`, `goose_hang` use them). Add:

```c
struct goose_auth_stats {
    uint32_t enabled;      /* 1 if the guard was started with -k */
    uint8_t  keyId[4];     /* goose_auth_key_id(), zero when off */
    uint32_t txSigned;     /* frames sent with the extension */
    uint32_t rxAuthOk;     /* received frames whose MAC matched */
    uint32_t rxNoExt;      /* dropped: no extension */
    uint32_t rxBadExt;     /* dropped: CRC, length or shape of the extension wrong */
    uint32_t rxBadMac;     /* dropped: MAC did not match */
};
#define DCMD_GOOSE_GET_AUTH __DIOF(_DCMD_MISC, 0x64, struct goose_auth_stats)
```

`GOOSE_FRAME_MAX` stays 1518: it is the limit of a frame on the wire. With
authentication on, the largest plain frame a writer may send is
1518 - 56 = 1462 bytes. No buffer grows. Update the header comment.

### 5.3 `goose_guard.c`

- Option `-k <keyfile>` (getopt string, usage text, header comment). Globals
  `static int authOn; static uint8_t authKey[32]; static struct
  goose_auth_stats auth;`.
- Key loading, in `main()` after the slog2 set-up and before BPF is opened:
  `open(O_RDONLY)`, `fstat`: regular file, size exactly 32, owner equal to
  `geteuid()`, `(st_mode & 077) == 0`; read 32 bytes; close. Then
  `goose_mac_selftest()` and `goose_auth_key_id()`. Any failure: one
  `SLOG2_ERROR` line that names the reason and never the key, then
  `return 6`. The guard never starts without authentication when `-k` was
  given (fail closed; slm will retry and /dev/goose stays absent).
  Do not combine `-k` with `-U`: the key must be readable by the uid the
  guard starts with.
- Start-up log, only with `-k`:
  `authentication on: HMAC-SHA256, 56-byte extension, key id %02x%02x%02x%02x`.
  Without `-k` no new line is logged (the start-up log must stay as on main).
- `ioWrite()`: after `txCheck()` returned EOK and before the source MAC is
  set: `if (authOn) { r = goose_auth_seal(frame, &wire, sizeof(frame), authKey); }`
  with `size_t wire = n`. NOT_PLAIN or MALFORMED: `stats.txRejected++`, log
  (first 5, as the existing refusal), `return EINVAL`. TOO_LONG:
  `stats.txRejected++`, log, `return EMSGSIZE`. Then
  `write(bpfFd, frame, wire)` must return `wire`. On success
  `stats.txFrames++`, `auth.txSigned++`, and
  `_IO_SET_WRITE_NBYTES(ctp, n)` with the writer's own `n`, so the writer
  sees a complete write.
- `drainBpf()`: inside the existing `caplen` check, before `rxAccept()`:

```c
uint8_t* fr = p + h->bh_hdrlen;
size_t len = h->bh_caplen;
stats.rxFrames++;
if (authOn) {
    switch (goose_auth_open(fr, &len, authKey)) {
    case GOOSE_AUTH_OK:        auth.rxAuthOk++; break;
    case GOOSE_AUTH_MALFORMED: /* count and log exactly like the parser failure in rxAccept() */ ...; goto next;
    case GOOSE_AUTH_NO_EXT:    auth.rxNoExt++;  /* log */ goto next;
    case GOOSE_AUTH_BAD_EXT:   auth.rxBadExt++; /* log */ goto next;
    default:                   auth.rxBadMac++; /* log */ goto next;
    }
}
if (rxAccept(fr, len))
    deliver(fr, len);
```

  Log lines use `logThis()` (first 10, then every 100th) and give the frame
  length, the source MAC and the count so far, for example
  `dropped a %u-byte frame from %02x:..: no authentication extension (%u so far)`.
  They never print MAC values or key material.
  `-R` (replay check off) does not turn the authentication off.
- `ioDevctl()`: `DCMD_GOOSE_GET_AUTH` copies `auth` (with `enabled` and
  `keyId` set at start-up). It works with and without `-k`.
- Nothing else in the guard changes. In particular the per-APPID table is
  only updated by `rxAccept()`, so it only ever sees authenticated frames
  when `-k` is on.

### 5.4 `goose_top.c`, `net_probe.c`

Both call `DCMD_GOOSE_GET_AUTH` and print one more line only when
`enabled == 1`, so their output with authentication off is the same as on
main:

`authentication on (key id xxxxxxxx): signed N | MAC ok N, no extension N, bad extension N, bad MAC N`

If the devctl fails (an older guard) they print nothing extra.

### 5.5 Build files

`apps/CMakeLists.txt`: `goose_guard` gets `goose_auth.c`,
`goose_mac_openssl.c` and links `crypto` (QNX x86_64 and aarch64le; the
aarch64 compile check must still pass). `scripts/host-tests.sh` builds
`tests/test_goose_auth.c` with `-l:libcrypto.so.3`. `scripts/static-check.sh`
covers the new files (cppcheck, gcc `-fanalyzer`, the qcc analyzer).
`scripts/hardening-check.sh` output for the guard must stay as it is except
for the added library.

### 5.6 Key file

- 32 random bytes, raw. Made at test or build time:
  `( umask 077; head -c 32 /dev/urandom > "$QNX_WORK/goose-auth/goose.key" )`.
  Never in the repository, never printed, never in evidence. `.gitignore`
  on this branch already lists `*.key` as a second line of defence.
- On a guest: `/data/demo/goose.key`, owner uid 1101 (the guard), group 0,
  mode 400. Not group 1100: the relay and breaker are in that group.
- Development image: `install_apps` in `scripts/lib-guests.sh` copies it and
  sets owner and mode when `GOOSE_AUTH=1`. The same file goes to both guests.
- Production images (superseded: now on by default, section 8):
  `scripts/build-image.sh` with `GOOSE_AUTH=1` adds `[uid=1101 gid=0 perms=400] demo/goose.key=$GOOSE_KEY_FILE` to
  `data_files.custom` and `-k /data/demo/goose.key` to the guard's
  `<SLM:args>` in the generated `slm.xml`. It stops with an error if the key
  file is missing or not 32 bytes. Without `GOOSE_AUTH=1` the build files
  must be identical to those of main (compare as in
  `evidence/x86-image-compare.txt`).

### 5.7 Security policy

- No new ability and no new type. Checked on the development image
  (`evidence/goose-auth-libcrypto.txt`): `goose_guard_t` with uid 1101 loads
  libcrypto and reads the key; uid 1102 (`relay_t`) and uid 1103
  (`breaker_t`) get "Permission denied" on the key file.
- What protects the key is the file owner and mode. The QNX security policy
  has no rule that limits one file on a filesystem to one type:
  `relay_t` and `breaker_t` also hold `channel_connect:devb_t` (they write
  log files there). Say this plainly in the policy header comment and the
  threat model; do not write "readable only by the guard's type".
- The root login of the development image can read the key (root passes the
  file mode). The production image has no login.
- If the guard under slm at boot needs anything new, find it the documented
  way (`--secpol=open`, `/dev/secpolgenerate/policy`) and record it. Do not
  guess abilities.

### 5.8 Injector (`scripts/inject/goose_inject.py`)

Import `seal`, `verify`, `crc16` from `goose_auth_sample.py` (same folder).
Additions, all still limited to our QEMU socket network:

- `--key KEYFILE` before the command: every frame the command builds is
  sealed with that key (forge, flood, and the S1 frames confrev, dataset,
  simulation, ndscom, members). `replay` sends the captured bytes as they
  are, with or without `--key`.
- New commands for the authentication test:
  - `forge STNUM SQNUM TRIP` without `--key`: forged trip, no extension
    (exists already).
  - `--key WRONG forge ...`: forged trip signed with another key.
  - `--key KEY auth-tamper STNUM SQNUM`: sealed, then one APDU byte changed.
  - `--key KEY auth-badcrc STNUM SQNUM`: sealed, then Reserved2 changed.
  - `--key KEY auth-short STNUM SQNUM`: sealed, then the last 8 bytes cut.
  - `auth-strip PCAP STNUM SQNUM`: a captured signed frame with the
    extension removed and the Reserved fields set to zero.
  - `verify KEYFILE PCAP`: prints, per GOOSE frame, accepted or dropped and
    why (the Python check of what the C guard signed).

### 5.9 Scripts and mode switch

One switch: environment variable `GOOSE_AUTH=1`. Unset or 0 means off, and
then every script must run the same commands as on main.

- `scripts/lib-guests.sh`: with `GOOSE_AUTH=1`, make the key if missing, add
  `-k /data/demo/goose.key` to `RUN_GUARD`, and make `slm_test_config` and a
  new `slm_auth_config a|b <out>` add it to the guard's `<SLM:args>`.
  `build-image.sh` keeps refusing `-H` in a production config.
- Evidence of an auth-on run goes to `evidence/auth-on/` (same file names),
  so the off-mode files in `evidence/` stay comparable with main. Scripts
  that write evidence take the folder from one variable
  (`EV="${EVIDENCE_DIR:-evidence}"`; `replay-test.sh` already has `$EV`).
  `scripts/notime.py check` must cover `evidence/auth-on/*` in `test-all.sh`.
- `scripts/replay-test.sh` with `GOOSE_AUTH=1`: the S1 frames and the flood
  are sent with `--key` (the breaker's own checks are still what is tested);
  the replay cases stay as they are (captured frames are signed); the
  EXPECTED GAP case changes to "a forged frame with higher counters and no
  key did not open the breaker, and the real relay is not locked out".
- `scripts/demo.sh` with `GOOSE_AUTH=1`: one more step after the replay step:
  "Forged trip with higher counters, no key: guard B dropped it, breaker
  still closed". With it off the demo keeps its 15 steps.
- `scripts/prod-test.sh` with `GOOSE_AUTH=1`: see 6.3.
- New `scripts/auth-test.sh`: see 6.4. Add it to tier 3 of `test-all.sh`.

### 5.10 Documents

`docs/DECISIONS.md` (dated entries), `docs/HANDOFF.md` (status and the "for
the README" entry of section 7), `docs/THREAT_MODEL.md` (row 2 and the open
items), `THIRD_PARTY_NOTICES.md` (OpenSSL), comments in `goose_guard.c`,
`goose_dev.h`, `policy/secpol.txt`. Not the README (it is rewritten later).

## 6. Test plan

No measured times in any output. Every result is pass or fail.

### 6.1 Authentication off (default) must equal main

- `scripts/test-all.sh 3`: 26 of 26 (plus the new auth test, which sets its
  own mode). `evidence/test-all.txt`.
- The build files and file lists of the dev and production images built
  without `GOOSE_AUTH` are identical to those of main except the changed
  guard, `goose_top` and `net_probe` binaries (method of
  `evidence/x86-image-compare.txt`). Save as
  `evidence/goose-auth-off-compare.txt`.
- A capture of the relay's frames with the new guard and no `-k`: Reserved1
  and Reserved2 are zero and there is no trailer
  (`tshark -e goose.reserve1 -e goose.reserve2 -e vlan.trailer`). Part of
  `auth-test.sh`.
- The guard's start-up log without `-k` has the same lines as on main.
- `scripts/supervise-test.sh` 44 of 44, `scripts/demo.sh` 15 of 15,
  `scripts/prod-test.sh` 21 of 21 (all inside tier 3).

### 6.2 Authentication on

- `GOOSE_AUTH=1 scripts/test-all.sh 3`: every check passes, with the changes
  to `replay-test.sh` and `demo.sh` named in 5.9. Evidence in
  `evidence/auth-on/` (including `test-all.txt`, `demo-run.txt`,
  `replay-after.txt`, `supervise-test.txt`).
- Supervision still works with it on: after a guard kill and after a hung
  guard, the restarted guard loads the key again and a trip opens the
  breaker.

### 6.3 Production images with it on

`GOOSE_AUTH=1 scripts/build-image.sh prod-a` and `prod-b`, then
`GOOSE_AUTH=1 scripts/prod-test.sh`, from outside only:

- both consoles show the guard line "authentication on" with the same key id;
- the capture of the GOOSE network shows the extension on every relay frame,
  and `goose_inject.py verify` with the host's copy of the key accepts each
  one;
- a trip started over MMS opens the breaker;
- a forged unsigned trip from the host does not open it (position read over
  MMS), and a real trip afterwards still does.

Evidence: `evidence/auth-on/prod-test.txt`, `prod-console-{a,b}.txt`,
`prod.pcap`, `prod-tshark.txt`.

### 6.4 New `scripts/auth-test.sh` (development image, both guests)

Evidence `evidence/auth-test.txt`, `evidence/auth-test.pcap` (guest B's NIC),
`evidence/auth-test-tshark.txt`. Counters are read with `net_probe -s` or
`goose_top -n 1` on guest B. Cases:

1. Off: guards without `-k`; one trip works; frames on the wire have no
   extension; `DCMD_GOOSE_GET_AUTH` reports off (no extra line).
2. On: both guards log "authentication on" with the same key id.
3. Key file: owner 1101, mode 400; `cat` as uid 1102 with `relay_t` and as
   uid 1103 with `breaker_t` fails.
4. A guard given a 31-byte key, a group-readable key, or a missing file
   exits with code 6 and /dev/goose does not appear.
5. Real trip: the breaker opens. Guard A: signed > 0. Guard B: MAC ok > 0;
   no extension, bad extension and bad MAC all 0.
6. Wire check: every relay frame in the capture has Reserved1 low byte 56 and
   a 56-byte trailer; tshark decodes each GOOSE PDU with no malformed mark and
   no expert message; `goose_inject.py verify` accepts each (Python checks
   what the C code signed).
7. Forged trip, higher counters, no extension: breaker stays closed, "no
   extension" +1, replay state unchanged; a real trip afterwards opens the
   breaker (no lock-out). This is the gap of `evidence/replay-after.txt`
   closing.
8. The same forged trip signed with a wrong key: "bad MAC" +1, breaker closed.
9. `auth-tamper`: "bad MAC" +1. `auth-badcrc` and `auth-short`: "bad
   extension" +1 each. `auth-strip`: "no extension" +1. Breaker closed each
   time.
10. A signed frame captured earlier, replayed: "MAC ok" +1 and
    rxReplayDropped +1; breaker unchanged. Shows the order and that the
    replay check is still needed.
11. Flood of unsigned frames with foreign APPIDs: the APPID table in
    `goose_top` still lists only 0x3001; guard and breaker keep running.
12. Stated limit: a forged trip signed with the right key and higher counters
    is accepted and opens the breaker. Label it EXPECTED LIMIT (anyone who
    holds the key can forge).
13. Publisher on, subscriber off: guard B restarted without `-k`; a trip from
    the signing relay still opens the breaker (a receiver that does not know
    the extension ignores it).
14. Publisher off, subscriber on: guard B with `-k`, guard A restarted
    without; the breaker receives nothing, raises the lost-GOOSE alarm, and
    "no extension" grows (fail closed). Restore both and a trip works.
15. `goose_top` and `net_probe -s` show the authentication line.

### 6.5 Other checks

- Host: `scripts/host-tests.sh` with `test_goose_auth` under ASan/UBSan, gcc
  and clang; tier 1 and CI green on the branch.
- `scripts/static-check.sh`, `scripts/hardening-check.sh`,
  `scripts/secret-scan.sh` (no key in the tree or history),
  `scripts/build-aarch64-check.sh`.
- `scripts/redecode-pcaps.sh` over the new captures.
- Main is not touched until the user decides to merge.

## 7. Risks and gaps

### 7.1 Gaps against IEC 62351-6

The four main limits, in plain words:

1. **One shared group key.** Both guards use the same 32-byte key for all
   APPIDs, so any holder of the key can sign any GOOSE frame. This is the
   group-key design that public descriptions of IEC 62351-6 give: a receiver
   cannot tell which key holder sent a frame.
2. **No key rotation and no key server.** The key is made once and copied to
   both guests. IEC 62351-9 would add a key server and key distribution; we
   did not build it.
3. **Key protected by uid and file mode only.** The key is a file owned by
   the guard's uid with mode 400, because the QEMU guests have no hardware
   security chip to hold it.
4. **Layout not confirmed against the paid standard.** We built the
   extension from public descriptions and did not read the standard, so
   other vendors' devices may not accept our frames.

More detail:

- **No key management.** No key distribution protocol and no key lifetime.
  The KeyID field is always 1 and the two key-time fields are always 0.
- **No rotation.** Changing the key means stopping both guards, replacing
  both files and starting them again; frames in between are dropped. A
  captured signed frame stays valid for as long as the key is used.
- **Extension layout not confirmed.** The position after the APDU, the use
  of the two Reserved fields and the order of the fields follow public
  descriptions (1.3). The tag numbers come from one published capture, the
  CRC parameters and the exact MAC input are our own reading, and the two
  key-time fields are always zero. We have not seen the standard's text, so a
  device that implements it may reject our frames.
- **Interoperability not tested** with any other implementation, and none is
  claimed.
- **Not covered by the MAC:** destination and source MAC and the 802.1Q tag.
- **No encryption.** Frames stay readable.
- **Layer-2 GOOSE only.** No Sampled Values, no R-GOOSE.

### 7.2 Risks in this design

- **Replay after a subscriber guard restart.** Superseded (section 8): with
  `-k` the replay state is kept in shared memory, so a guard restart keeps
  it. As designed, the state was in memory and a restarted guard accepted
  the first authenticated frame per APPID whatever its counters.
- **Key at rest.** The key is a clear file on the data partition, protected
  by owner and mode only. Root on the development image can read it; anyone
  with the disk image file on the host can read it. No hardware key store.
- **Both ends must change together.** A subscriber guard with `-k` drops
  every frame of a publisher without it, and the breaker raises the
  lost-GOOSE alarm. There is no "check but do not drop" mode.
- **More code in the guard.** The guard links libcrypto (about 5 MB), though
  it calls three functions. A fault in it now sits in the only program that
  opens BPF and in the trip path.
- **Work per frame.** Every received GOOSE frame that passes the cheap
  checks costs one HMAC at the trip priority. Superseded in part (section 8):
  the build adds a receive allowlist and a receive rate limit before the
  HMAC, so a flood cannot make the guard compute an HMAC for every frame;
  as designed there was no receive-side rate limit. Not measured (licence).
- **Larger frames.** 56 more bytes per frame; a plain frame above 1462 bytes
  is refused with authentication on. Our trip frame is far below that.
- **No status over MMS.** The relay and breaker do not know whether
  authentication is on; only the guard's log, `goose_top` and `net_probe`
  show it.
- **`HMAC()` allocates inside libcrypto on each call.** It works; it has not
  been examined for worst-case behaviour, and we publish no timing.

### 7.3 Threat model text (for the builder to apply)

Superseded: the applied text is in `docs/THREAT_MODEL.md` rows 1 and 2. The
"replay right after a subscriber guard restart" limit below no longer holds
(section 8).

Row 2, "forges a trip with higher counters":
- What stops it: "With `goose_guard -k` on both guests (optional, off by
  default): HMAC-SHA256 over each GOOSE frame with a pre-shared key; the guard
  drops frames without a valid value before the replay check. Off by default:
  nothing."
- Maps to: "IEC 62351-6 message authentication (follows the idea; extension
  layout from public descriptions, not checked against the standard;
  pre-shared key, no key management)".
- Evidence: `evidence/auth-test.txt`, `evidence/replay-after.txt` (off),
  `evidence/auth-on/replay-after.txt` (on).
- Still open: "Anyone holding the key can forge; no rotation; replay right
  after a subscriber guard restart; off by default."

Open items: change "GOOSE message authentication (IEC 62351-6): not built"
to "optional, pre-shared key, not IEC 62351-6 compliant; key management
(IEC 62351-9) not built".

### 7.4 README entry (for the "for the README" list in HANDOFF)

Superseded: the current entry is in `docs/HANDOFF.md` ("For the README").
The receive order and the replay limit below no longer hold (section 8).

"Optional GOOSE message authentication (off by default): with
`goose_guard -k`, the guard adds an HMAC-SHA256 value to every GOOSE frame it
sends and drops received frames without a valid one, before its replay check.
The relay, breaker and library are unchanged. It follows the idea of the
IEC 62351-6 extension (value after the APDU, Reserved fields used) but is not
compliant: the extension layout is taken from public descriptions and not
checked against the standard, one pre-shared key in a file, no key
management, no rotation, not tested against other devices. tshark still
decodes the GOOSE PDU and shows the extension as a trailer. Evidence:
`evidence/auth-test.txt`, `evidence/goose-auth-tshark.txt`,
`evidence/auth-on/`. Limits: anyone with the key can forge; a replay right
after a subscriber guard restart passes the guard."

## 8. As built: differences from this design

Recorded with reasons in `docs/DECISIONS.md` (2026-12-12 entries).

- **Receive order.** Not "MAC first". With `-k` the guard checks: frame size,
  GOOSE multicast destination and EtherType; GOOSE header parse; a receive
  allowlist (new option `-A appid:mac`); extension present, CRC, length and
  the 24 fixed bytes; a receive rate limit (new option `-q`, default 200
  frames/s per `-A` rule); then the HMAC; then the replay check; then the
  extension is removed. A flood cannot make the guard compute an HMAC for a
  frame that a cheap check drops. `-A` and `-q` need `-k`.
- **API.** `goose_auth_open()` is split into `goose_auth_check()` (no key),
  `goose_auth_verify()` (check and MAC) and `goose_auth_strip()`;
  `goose_auth_open()` is kept as verify plus strip. `goose_mac_wipe()`
  (OPENSSL_cleanse) is added.
- **Seal and padding.** Seal drops bytes after the APDU (Ethernet padding)
  before it adds the extension, instead of refusing the frame.
- **Key file.** Opened with `O_NOFOLLOW`; at least 32 bytes (the first 32 are
  the key), not exactly 32. Wiped with OPENSSL_cleanse at exit and on SIGTERM,
  SIGINT and SIGHUP.
- **Replay state.** With `-k` it is kept in the shared memory object
  `/dev/shmem/goose_guard.replay` (owner 1101, mode 600), so a guard restart
  no longer opens the replay window of 7.2. A reboot clears shared memory;
  see the next point.
  With `-k` an authenticated frame with a newer header time t is taken as a
  new publisher state. No time window on t (t does not move during
  heartbeats).
- **Replay rule with `-k` (review of 7bc1ca9).** Because t is covered by the
  MAC, a frame whose t is older than the last accepted t for its APPID is
  dropped as old, whatever its counters. Before this fix, after a relay
  restart (stored stNum 1) an old signed trip frame with a higher stNum
  passed the guard; the breaker's own t check still refused it. The rule is
  the plain C function `goose_replay_is_new()` in `goose_hdr.c`, covered by
  `tests/test_goose_hdr.c`; `scripts/auth-test.sh` replays a captured signed
  trip after a relay restart. Without `-k` the rule is the one on `main`.
- **Replay state over a reboot (option `-s statefile`, needs `-k`).** The
  guard saves stNum, sqNum and t per APPID to a file, by default
  `/data/demo/guard/replay.state` in a directory owned by uid 1101 with mode
  700 (`install_apps` and `scripts/build-image.sh` make it). File format
  (`goose_state.c`, host test `tests/test_goose_state.c`): magic, version,
  count, 32 fixed entries, then an HMAC-SHA256 with the guard's key over the
  rest; 620 bytes.
  - Saved only when stNum or t of an APPID changes (not on heartbeats), by a
    writer thread at priority 10: temporary file, fsync, rename. The receive
    path only copies the table under a mutex; it does no file I/O.
  - Read at start-up only when the shared memory object is new (after a
    reboot); after a guard restart the shared memory wins. Opened with
    `O_NOFOLLOW` and checked like the key file (regular file, owner the
    guard's uid, no group or other bits, exact size), then the MAC.
  - Missing file: one info line, empty state. Wrong owner, mode, size or MAC:
    one warning, empty state. Both are shown in `goose_top` and `net_probe -s`
    (`stateFile`). This fails open on purpose: whoever can change the file is
    root or uid 1101 and can read the key anyway.
  - A publisher restart (stNum 1, sqNum 0, newer t) is accepted, so is a
    publisher that kept running while only the subscriber rebooted (same
    stNum, higher sqNum).
  - Protection is uid and file mode only; the security policy cannot tie one
    file on a file system to a type.
  - Remaining gap: frames of the very last state before the reboot (same
    stNum and t, a sqNum above the saved one) can still be replayed after the
    reboot until the publisher sends its next new frame, because heartbeats
    are not saved. Closing it would need a file write on every heartbeat.
  - `scripts/auth-test.sh` part 3: guest B rebooted with the relay running,
    then both guests rebooted; each time a captured old signed trip replayed
    before any relay frame is dropped, and the relay is accepted afterwards.
  - `scripts/prod-test.sh` (production images, from outside): after the
    trips, guest B is rebooted with the same disk; its console shows the
    guard's line "replay state file /data/demo/guard/replay.state: 1 APPID(s)
    loaded" and no failed save, and the breaker accepts the relay and opens on
    a new trip (`evidence/prod-test.txt`, `evidence/prod-console-b-reboot.txt`).
    The replay of an old signed trip after a reboot is tested on the
    development image only (`scripts/auth-test.sh` part 3).
  - The save is done by a separate thread after the state change, so a state
    change just before a power loss may be missing from the file.
- **Core files.** With `-k` the guard sets RLIMIT_CORE to 0 before it reads
  the key, so a core file of the guard cannot hold the key; `pidin rlimits`
  shows "Core dump 0 : 0" for the guard with `-k` and "infinity" without it
  (`scripts/auth-test.sh`). The dumper usage text in QNX 8.0 says dumper
  keeps to RLIMIT_CORE unless it is started with `-H`; the images start it
  without `-H`. We could not show dumper honouring the limit: on our images
  dumper writes no core file for any process (the secure policy refuses it
  `introspection_get_proc_info()`, slog2 shows "Operation not permitted"), and
  the policy lets root send the guard only signals 0, 2, 9, 15, 19, 23 and 25,
  none of which makes a core file.
- **Option checks.** `-q` must be a whole number from 1 to 100000 frames/s.
  `-A` must be `appid:mac` with an APPID up to 0xffff and a GOOSE multicast
  destination `01:0c:cd:01:xx:xx`, with nothing after it. Anything else: a
  message on stderr and exit code 1, before the key is read.
- **Authentication off.** The receive and send paths, the wire bytes, the log
  lines and the counters are those of `main`. Two differences are not on the
  wire: the guard binary needs `libcrypto.so.3` to load even without `-k`
  (it is in the IFS of all three images), and the new devctl
  `DCMD_GOOSE_GET_AUTH` answers with `enabled = 0`.
- **Recovery after a key-holder forgery or a publisher clock set back.**
  Whoever holds the key can sign a frame with a future t or high counters;
  the guard then refuses the real relay's frames as old until the relay's t
  passes the forged one. The same happens if the relay's clock is set back.
  On our setup the guests take their time from the host at boot, so a host
  clock stepped back between two relay boots has the same effect.
  Recovery on the subscriber: stop the guard, remove
  `/dev/shmem/goose_guard.replay` and the state file
  `/data/demo/guard/replay.state`, start the guard again (slm does this when
  the guard is killed), then restart the breaker so it forgets its own state
  too. `scripts/auth-test.sh` (`reset_b`) does exactly this.
- **Production default (review of 7bc1ca9, item 7).** The production images
  (`scripts/build-image.sh prod-a|prod-b`, `scripts/prod-test.sh`) are built
  with authentication on by default, as review decision 5 asked;
  `GOOSE_AUTH=0` builds them without it. The development image never holds
  the key, and its tests run without authentication unless `GOOSE_AUTH=1`.
  The demo for the video runs with `GOOSE_AUTH=1 scripts/demo.sh`.
- **Counters.** `struct goose_auth_stats` has more fields than 5.2:
  `rxDenied`, `rxRateLimited` (the new receive checks), `replayStore`,
  `replayKept` (shared memory) and `stateFile`, `stateLoaded`, `stateSaves`,
  `stateSaveErrors` (state file).
- **Tests.** `scripts/auth-test.sh` runs the cases of 6.4 in both modes, plus
  the simulation-bit change with a recomputed CRC, a receive-rate-limit case
  and a replay right after a guard restart. To recover from a forged frame
  that was accepted it restarts guard B and the breaker, not the relay (see
  the clock limit in `docs/DECISIONS.md`).

Results: `evidence/auth-test.txt`, `evidence/auth-test-tshark.txt`,
`evidence/auth-on/` (the full test run and the production images with
authentication on), `evidence/test-all.txt` (off).

