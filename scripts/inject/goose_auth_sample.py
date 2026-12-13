#!/usr/bin/env python3
# goose_auth_sample.py - tool for the frame layout in docs/GOOSE_AUTH.md.
#
# Builds a few GOOSE frames with the authentication extension in different
# placements and writes them to a pcap file, so tshark can show which
# placement keeps the GOOSE PDU decodable. It sends nothing to any network.
# It is also the reference for the byte layout: `verify` checks a frame the
# same way goose_guard will.
#
# Usage: goose_auth_sample.py make KEYFILE OUT.pcap
#        goose_auth_sample.py verify KEYFILE IN.pcap
#        goose_auth_sample.py vector KEYFILE      print "plain <hex>" and "sealed <hex>" for
#                                                 one frame (the C unit test compares its own
#                                                 output with these lines, byte for byte)
# KEYFILE: 32 random bytes, made at test time outside the repository.
# Frames written by `make` (frame number in the pcap):
#   1  plain frame, no extension (what a guard without -k sends)
#   2  extension after the APDU, Length does not count it, Reserved1 low
#      byte = extension length, Reserved2 = CRC          <- the layout used
#   3  as 2, but Length counts the extension too
#   4  as 2, but Reserved1 and Reserved2 left at zero
#   5  as 2, with the simulation bit of Reserved1 set
#   6  as 2, signed with a different key (must fail `verify`)
#   7  as 2, one APDU byte changed after signing (must fail `verify`)
# Capture times in the pcap are the frame number, not real time, and the
# GOOSE header time t is a fixed value.
# Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
import hashlib
import hmac
import struct
import sys

import goose_inject as gi

T_FIXED = 1767225600            # fixed header time t, so the output never changes
MAC_LEN = 32
# The extension, 56 bytes. Outer SEQUENCE and [4] wrapper, then version,
# TimeOfCurrentKey, TimeToNextKey, KeyID, and the MAC value. The field order
# and the two wrappers are as in two public implementations; the inner tag
# numbers are those of one published capture (docs/GOOSE_AUTH.md 1.4). There is
# no key management, so both key times are 0 and the KeyID is always 1.
EXT_HEAD = bytes.fromhex('3036' 'a434' '800101' '810400000000' '820100' '840400000001' '8520')
EXT_LEN = len(EXT_HEAD) + MAC_LEN   # 24 + 32 = 56 bytes


def crc16(data):
    """CRC-16 of ISO/IEC 13239 (X.25): poly 0x1021 reflected (0x8408), init
    0xFFFF, final XOR 0xFFFF. Check value for b'123456789' is 0x906E."""
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc ^ 0xFFFF


def eth_off(f):
    """Offset of the EtherType 0x88B8 in frame f."""
    off = 16 if f[12:14] == b'\x81\x00' else 12
    if f[off:off + 2] != b'\x88\xb8':
        raise ValueError('not a GOOSE frame')
    return off


def seal(f, key, length_counts_ext=False, set_reserved=True, sim=False):
    """Return frame f (plain, Reserved fields zero, no trailing bytes) with the extension added."""
    e = eth_off(f)
    a = e + 2
    length = struct.unpack_from('>H', f, a + 2)[0]
    if len(f) != a + length:
        raise ValueError('frame has bytes after the APDU')
    r1 = (0x8000 if sim else 0) | (EXT_LEN if set_reserved else 0)
    hdr = f[e:a + 2] + struct.pack('>HH', length + (EXT_LEN if length_counts_ext else 0), r1)
    r2 = crc16(hdr) if set_reserved else 0
    body = f[:e] + hdr + struct.pack('>H', r2) + f[a + 8:]
    signed = body[e:] + EXT_HEAD            # EtherType .. last byte before the MAC value
    return body + EXT_HEAD + hmac.new(key, signed, hashlib.sha256).digest()


def verify(f, key):
    """Check frame f as goose_guard will. Returns (ok, reason)."""
    e = eth_off(f)
    a = e + 2
    if len(f) < a + 8:
        return False, 'short frame'
    length, r1, r2 = struct.unpack_from('>HHH', f, a + 2)
    ext_len = r1 & 0x00FF
    if ext_len == 0:
        return False, 'no extension (Reserved1 length byte is 0)'
    if r2 != crc16(f[e:a + 6]):
        return False, 'Reserved2 CRC does not match'
    x = a + length                           # the extension starts where the APDU ends
    if ext_len != EXT_LEN or len(f) < x + ext_len:
        return False, 'extension length wrong or outside the frame'
    h = len(EXT_HEAD)
    if f[x:x + h] != EXT_HEAD:
        return False, 'extension header not as expected'
    mac = hmac.new(key, f[e:x + h], hashlib.sha256).digest()
    if not hmac.compare_digest(mac, f[x + h:x + h + MAC_LEN]):
        return False, 'MAC does not match'
    return True, 'MAC ok'


def write_pcap(path, frames):
    with open(path, 'wb') as out:
        out.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, f in enumerate(frames, 1):
            out.write(struct.pack('<IIII', i, 0, len(f), len(f)) + f)


def main(argv):
    if not ((len(argv) == 4 and argv[1] in ('make', 'verify')) or (len(argv) == 3 and argv[1] == 'vector')):
        sys.exit('usage: goose_auth_sample.py make|verify KEYFILE FILE.pcap | vector KEYFILE')
    key = open(argv[2], 'rb').read()
    if len(key) != 32:
        sys.exit('key file must hold exactly 32 bytes')
    assert crc16(b'123456789') == 0x906E
    if argv[1] == 'vector':
        plain = gi.frame(gi.pdu(7, 0, True, t=T_FIXED))
        print('plain %s' % plain.hex())
        print('sealed %s' % seal(plain, key).hex())
        return 0
    if argv[1] == 'make':
        plain = gi.frame(gi.pdu(7, 0, True, t=T_FIXED))
        other = bytes(b ^ 0x5A for b in key)
        tampered = bytearray(seal(plain, key))
        tampered[eth_off(plain) + 30] ^= 0x01
        frames = [plain, seal(plain, key), seal(plain, key, length_counts_ext=True),
                  seal(plain, key, set_reserved=False), seal(plain, key, sim=True),
                  seal(plain, other), bytes(tampered)]
        write_pcap(argv[3], frames)
        print('wrote %d frames to %s (plain %d bytes, with extension %d bytes)' %
              (len(frames), argv[3], len(plain), len(frames[1])))
        return 0
    for i, f in enumerate(gi.read_pcap(argv[3]), 1):
        ok, why = verify(f, key)
        print('frame %d: %s (%s)' % (i, 'accepted' if ok else 'dropped', why))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
