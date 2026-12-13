#!/usr/bin/env python3
# goose_inject.py - send test GOOSE frames into the project's own QEMU socket network.
#
# SCOPE: this tool sends only to the QEMU "-netdev socket,mcast=230.0.0.1:12345,
# localaddr=127.0.0.1" network that scripts/lib-guests.sh creates for the two
# demo guests. The multicast group, port and the 127.0.0.1 interface are fixed
# below; the datagrams never leave the host's loopback interface (TTL 0). It
# needs no root. Do not point it at any other network.
#
# QEMU's socket netdev carries one Ethernet frame per UDP datagram, so a
# datagram sent here reaches vtnet1 of both guests like a frame on a switch.
#
# Usage: goose_inject.py [--key KEYFILE] <command> [args]
#   --key KEYFILE             add the authentication extension of goose_guard -k
#                             (docs/GOOSE_AUTH.md) to every frame that forge,
#                             flood, burst and the input-check commands build, signed with
#                             this 32-byte key; replay sends captured bytes as they are
#   replay PCAP STNUM SQNUM   resend the frame with this stNum/sqNum from a capture
#   forge  STNUM SQNUM TRIP   build a trip-message frame with these counters
#                             (without --key: a forged frame with higher counters
#                             and no authentication extension)
#   truncated                 valid header, PDU cut in the middle
#   oversized                 1600-byte frame (above the 1518-byte maximum)
#   badlen                    ASN.1 length fields that point past the frame end
#   ethertype                 GOOSE payload with EtherType 0x0800
#   flood N                   N valid-looking heartbeats with a foreign APPID
#   confrev | dataset | simulation | ndscom | members   (input-check frames)
#   burst N                   N trip frames for the relay's APPID, sent at once
#                             (with --key OTHERKEY: well-formed extension, wrong MAC)
# Authentication test frames (need --key; each is a trip frame with STNUM SQNUM):
#   auth-tamper STNUM SQNUM   signed, then one APDU byte changed
#   auth-badcrc STNUM SQNUM   signed, then Reserved2 (the CRC) changed
#   auth-short  STNUM SQNUM   signed, then the last 8 bytes cut off
#   auth-simflip STNUM SQNUM  signed, then the simulation bit of Reserved1 set and
#                             the CRC computed again (only the MAC can catch it)
#   auth-strip PCAP STNUM SQNUM  a captured signed frame with the extension
#                             removed, Reserved1/Reserved2 set to zero and the
#                             source MAC set to this tool's address
#   verify KEYFILE PCAP       no sending: print for each GOOSE frame whether
#                             goose_guard -k with this key would accept it
# Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
import socket
import struct
import sys
import time

GROUP, PORT, LOCAL = '230.0.0.1', 12345, '127.0.0.1'

DST = bytes.fromhex('010ccd010030')
SRC = bytes.fromhex('02000000beef')       # locally administered, marks injected frames
APPID = 0x3001
GOCB = b'QNXRelayA/LLN0$GO$gcbTrip'
DATSET = b'QNXRelayA/LLN0$dsTrip'
GOID = b'QNXRelayA_Trip'


def sender():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(LOCAL))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 0)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
    return s


def send(frames):
    s = sender()
    for f in frames:
        s.sendto(f, (GROUP, PORT))
    s.close()


def tlv(tag, value):
    n = len(value)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = bytes([0x81, n])
    else:
        ln = bytes([0x82, n >> 8, n & 0xff])
    return bytes([tag]) + ln + value


def uint(v):
    b = v.to_bytes((v.bit_length() + 8) // 8 or 1, 'big')
    return b


def utc(t=None):
    t = time.time() if t is None else t
    sec = int(t)
    frac = int((t - sec) * (1 << 24))
    return struct.pack('>I', sec) + frac.to_bytes(3, 'big') + b'\x0a'


def pdu(stnum, sqnum, trip, confrev=1, datset=DATSET, sim=False, ndscom=False, members=None, t=None):
    if members is None:
        members = [tlv(0x83, b'\x01' if trip else b'\x00'),       # trip BOOLEAN
                   tlv(0x85, uint(1)),                             # tripCount INT32
                   tlv(0x87, b'\x08' + struct.pack('>f', 800.0)),  # current FLOAT32
                   tlv(0x91, utc(t))]                              # changeTime UtcTime
    body = (tlv(0x80, GOCB) + tlv(0x81, uint(2000)) + tlv(0x82, datset) + tlv(0x83, GOID) +
            tlv(0x84, utc(t)) + tlv(0x85, uint(stnum)) + tlv(0x86, uint(sqnum)) +
            tlv(0x87, b'\xff' if sim else b'\x00') + tlv(0x88, uint(confrev)) +
            tlv(0x89, b'\xff' if ndscom else b'\x00') + tlv(0x8a, uint(len(members))) +
            tlv(0xab, b''.join(members)))
    return tlv(0x61, body)


def frame(goose_pdu, appid=APPID, ethertype=0x88b8):
    hdr = struct.pack('>HHHH', appid, 8 + len(goose_pdu), 0, 0)
    vlan = struct.pack('>HH', 0x8100, (4 << 13) | 0)
    return DST + SRC + vlan + struct.pack('>H', ethertype) + hdr + goose_pdu


def read_pcap(path):
    data = open(path, 'rb').read()
    if data[:4] == b'\xd4\xc3\xb2\xa1':
        end = '<'
    elif data[:4] == b'\xa1\xb2\xc3\xd4':
        end = '>'
    else:
        sys.exit('replay: %s is not a classic pcap file' % path)
    off = 24
    while off + 16 <= len(data):
        incl = struct.unpack_from(end + 'I', data, off + 8)[0]
        yield data[off + 16:off + 16 + incl]
        off += 16 + incl


def counters(f):
    """Return (stNum, sqNum) of a GOOSE frame, or None."""
    i = 12
    if f[i:i + 2] == b'\x81\x00':
        i += 4
    if f[i:i + 2] != b'\x88\xb8':
        return None
    i += 2 + 8
    if f[i] != 0x61:
        return None
    i += 1
    i += 1 + (f[i] & 0x7f if f[i] & 0x80 else 0)
    st = sq = None
    while i < len(f):
        tag, n = f[i], f[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7f
            n = int.from_bytes(f[i:i + k], 'big')
            i += k
        if tag == 0x85:
            st = int.from_bytes(f[i:i + n], 'big')
        elif tag == 0x86:
            sq = int.from_bytes(f[i:i + n], 'big')
        i += n
    return (st, sq) if st is not None and sq is not None else None


def auth_module():
    """goose_auth_sample.py from this folder (works under python3 -I too)."""
    import importlib.util
    import os
    if 'goose_auth_sample' in sys.modules:
        return sys.modules['goose_auth_sample']
    sys.modules.setdefault('goose_inject', sys.modules[__name__])
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'goose_auth_sample.py')
    spec = importlib.util.spec_from_file_location('goose_auth_sample', path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules['goose_auth_sample'] = mod
    spec.loader.exec_module(mod)
    return mod


def read_key(path):
    key = open(path, 'rb').read()
    if len(key) < 32:
        sys.exit('key file %s holds fewer than 32 bytes' % path)
    return key[:32]


def find_frame(path, st, sq):
    for f in read_pcap(path):
        try:
            c = counters(f)
        except IndexError:
            c = None
        if c == (st, sq):
            return f
    sys.exit('no frame with stNum %d sqNum %d in %s' % (st, sq, path))


def main(argv):
    key = None
    if len(argv) > 2 and argv[1] == '--key':
        key = read_key(argv[2])
        argv = argv[:1] + argv[3:]
    if len(argv) < 2:
        sys.exit(__doc__ or 'usage: goose_inject.py [--key KEYFILE] <command>')
    cmd = argv[1]
    sign = (lambda f: auth_module().seal(f, key)) if key else (lambda f: f)
    if cmd == 'verify':
        ga = auth_module()
        k = read_key(argv[2])
        for i, f in enumerate(read_pcap(argv[3]), 1):
            try:
                ok, why = ga.verify(f, k)
            except (ValueError, IndexError, struct.error) as e:
                ok, why = False, 'not a GOOSE frame (%s)' % e
            print('frame %d: %s (%s)' % (i, 'accepted' if ok else 'dropped', why))
        return 0
    if cmd.startswith('auth-'):
        ga = auth_module()
        if cmd == 'auth-strip':
            f = bytearray(find_frame(argv[2], int(argv[3]), int(argv[4])))
            e = ga.eth_off(f)
            a = e + 2
            length = struct.unpack_from('>H', f, a + 2)[0]
            f = f[:a + length]
            f[a + 5:a + 8] = b'\0\0\0'
            f[6:12] = SRC                   # mark it as injected, like every other frame of this tool
        else:
            if key is None:
                sys.exit('%s needs --key KEYFILE' % cmd)
            st, sq = int(argv[2]), int(argv[3])
            f = bytearray(ga.seal(frame(pdu(st, sq, True)), key))
            e = ga.eth_off(f)
            a = e + 2
            if cmd == 'auth-tamper':
                f[a + 30] ^= 0x01
            elif cmd == 'auth-badcrc':
                f[a + 7] ^= 0x01
            elif cmd == 'auth-short':
                f = f[:-8]
            elif cmd == 'auth-simflip':
                f[a + 4] |= 0x80
                f[a + 6:a + 8] = struct.pack('>H', ga.crc16(bytes(f[e:a + 6])))
            else:
                sys.exit('unknown command %s' % cmd)
        send([bytes(f)])
        print('%s: sent one frame (%d bytes)' % (cmd, len(f)))
        return 0
    if cmd == 'burst':
        n = int(argv[2]) if len(argv) > 2 else 1000
        send([sign(frame(pdu(500000 + i, 0, True))) for i in range(n)])
        print('burst: sent %d trip frames with APPID 0x%04x%s' % (n, APPID, ' (with extension)' if key else ''))
        return 0
    if cmd == 'replay':
        path, st, sq = argv[2], int(argv[3]), int(argv[4])
        for f in read_pcap(path):
            try:
                c = counters(f)
            except IndexError:      # a frame cut short (e.g. the last record of a live capture)
                c = None
            if c == (st, sq):
                send([f])
                print('replayed frame stNum %d sqNum %d from %s (%d bytes)' % (st, sq, path, len(f)))
                return 0
        sys.exit('replay: no frame with stNum %d sqNum %d in %s' % (st, sq, path))
    if cmd == 'forge':
        st, sq, trip = int(argv[2]), int(argv[3]), argv[4] == 'true'
        send([sign(frame(pdu(st, sq, trip)))])
        print('forged frame stNum %d sqNum %d trip %s%s' % (st, sq, trip, ' (signed with --key)' if key else ''))
        return 0
    good = frame(pdu(1, 0, False))
    if cmd == 'truncated':
        f = good[:len(good) // 2]
    elif cmd == 'oversized':
        f = good + bytes(1600 - len(good))
    elif cmd == 'badlen':
        # PDU length says 0x7fff bytes; the gocbRef length points past the end.
        p = pdu(1, 0, False)
        p = b'\x61\x82\x7f\xff' + b'\x80\x7f' + p[4:40]
        f = frame(p)
    elif cmd == 'ethertype':
        f = frame(pdu(1, 0, True), ethertype=0x0800)
    elif cmd == 'flood':
        n = int(argv[2]) if len(argv) > 2 else 2000
        send([sign(frame(pdu(1, i, False), appid=0x3999)) for i in range(n)])
        print('flood: sent %d frames with APPID 0x3999' % n)
        return 0
    elif cmd == 'confrev':
        f = frame(pdu(1 << 20, 0, True, confrev=7))
    elif cmd == 'dataset':
        f = frame(pdu(1 << 20, 0, True, datset=b'QNXRelayA/LLN0$dsOther'))
    elif cmd == 'simulation':
        f = frame(pdu(1 << 20, 0, True, sim=True))
    elif cmd == 'ndscom':
        f = frame(pdu(1 << 20, 0, True, ndscom=True))
    elif cmd == 'members':
        f = frame(pdu(1 << 20, 0, True, members=[tlv(0x85, uint(1)), tlv(0x83, b'\x01')]))
    else:
        sys.exit('unknown command %s' % cmd)
    if cmd in ('confrev', 'dataset', 'simulation', 'ndscom', 'members'):
        f = sign(f)
    send([f])
    print('%s: sent one frame (%d bytes)' % (cmd, len(f)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
