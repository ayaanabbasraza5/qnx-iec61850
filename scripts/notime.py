#!/usr/bin/env python3
# Remove measured times from evidence before it is committed.
#
# The QNX non-commercial licence (v7, clause 4.6(i)) forbids publishing the
# results of any performance or functional evaluation of the QNX software
# without BlackBerry's written approval. Our evidence reports pass/fail against
# thresholds instead, and this filter removes the clock readings that would let
# a reader work out timings. See docs/DECISIONS.md (2026-12-11, licence).
#
#   notime.py text  < in.txt > out.txt   strip clock times from log text
#   notime.py pcap  in.pcap out.pcap     set frame N's capture time to N-1 s
#                                        after 1970-01-01 (order kept, real
#                                        times gone); in place if in == out
#   notime.py fix FILE...                both of the above, in place; .pcap
#                                        files get the pcap rule, others text
#   notime.py check FILE...              exit 1 if a text file still has clock
#                                        times or timing columns, or a pcap
#                                        still has real capture times
#
# Protocol fields inside the frames (GOOSE t, UtcTime data values) are left as
# they are; the decoders do not print them.
#
# The text rule also replaces the home directory of whoever runs it with "~",
# so evidence does not carry a personal path (not a timing rule, but every
# evidence file passes through here).
import os
import re
import struct
import subprocess
import sys
import tempfile

TEXT_RULES = [
    # slog2info: "Mmm dd hh:mm:ss.mmm   relay.1073154 ..." -> "relay.1073154 ..."
    (re.compile(r'^[A-Z][a-z]{2} [ 0-9]\d \d\d:\d\d:\d\d\.\d{3}\s+', re.M), ''),
    # old rt_log prefix "[+    s.mmm s] "
    (re.compile(r'\[\+\s*\d+\.\d{3} s\] '), ''),
    # UtcTime values of this century printed by the demo subscriber: yyyymmddhhmmss.mmmZ
    (re.compile(r'\b20\d{12}\.\d{3}Z\b'), '<utc>'),
    # ISO date-time in headers: keep the date only
    (re.compile(r'\b(\d{4}-\d\d-\d\d)T\d\d:\d\d:\d\d(\.\d+)?Z\b'), r'\1'),
    # cmake: "-- Configuring done (s.ss)"
    (re.compile(r' \(\d+\.\d+s\)'), ''),
    # bare clock time HH:MM:SS(.mmm) anywhere else (not inside a MAC address)
    (re.compile(r'(?<![:\w])\d\d:\d\d:\d\d(\.\d+)?(?![:\w])'), '<time>'),
]


HOME = os.path.expanduser('~').rstrip('/')


def strip(s):
    for rx, rep in TEXT_RULES:
        s = rx.sub(rep, s)
    if len(HOME) > 1:
        s = re.sub(re.escape(HOME) + r'(?=/|\b)', '~', s)
    return s


def text():
    sys.stdout.write(strip(sys.stdin.read()))


def fix(files):
    for fn in files:
        if fn.endswith('.pcap'):
            pcap(fn, fn)
        else:
            with open(fn, encoding='utf-8', errors='surrogateescape', newline='') as f:
                s = f.read()
            with open(fn, 'w', encoding='utf-8', errors='surrogateescape', newline='') as f:
                f.write(strip(s))


def pcap(src, dst):
    with open(src, 'rb') as f:
        data = bytearray(f.read())
    if data[:4] == b'\x0a\x0d\x0d\x0a':
        # pcapng (tshark -w writes it): convert to classic pcap with editcap.
        fd, tmp = tempfile.mkstemp(suffix='.pcap')
        os.close(fd)
        try:
            subprocess.run(['editcap', '-F', 'pcap', src, tmp], check=True)
            with open(tmp, 'rb') as f:
                data = bytearray(f.read())
        finally:
            os.unlink(tmp)
    if len(data) < 24:
        sys.exit('notime: %s: not a pcap file' % src)
    magic = data[:4]
    if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1'):
        end = '<'
    elif magic in (b'\xa1\xb2\xc3\xd4', b'\xa1\xb2\x3c\x4d'):
        end = '>'
    else:
        sys.exit('notime: %s: not a classic pcap file (pcapng is not handled)' % src)
    off, n = 24, 0
    while off + 16 <= len(data):
        incl = struct.unpack_from(end + 'I', data, off + 8)[0]
        struct.pack_into(end + 'II', data, off, n, 0)
        off += 16 + incl
        n += 1
    if off != len(data):
        sys.exit('notime: %s: truncated record at byte %d' % (src, off))
    with open(dst, 'wb') as f:
        f.write(data)


CHECK_RULES = [rx for rx, _ in TEXT_RULES] + [
    re.compile(r'time_(relative|delta|epoch)'),
    re.compile(r'\bgap\b[^\n]{0,40}\b\d+ ?ms\b', re.I),
    re.compile(r'\bt=\+ *\d+ ?ms'),
]


def check(files):
    bad = 0
    for fn in files:
        if os.path.isdir(fn):        # e.g. evidence/auth-on given by a glob; check its files by name
            continue
        if fn.endswith('.pcap'):
            with open(fn, 'rb') as f:
                data = f.read()
            if data[:4] == b'\x0a\x0d\x0d\x0a':
                print('%s: pcapng with real capture times (run notime.py fix)' % fn)
                bad += 1
                continue
            end = '<' if data[:4] in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
            off, n = 24, 0
            while off + 16 <= len(data):
                sec, frac, incl = struct.unpack_from(end + 'III', data, off)
                if sec != n or frac != 0:
                    print('%s: frame %d has a real capture time' % (fn, n + 1))
                    bad += 1
                    break
                off += 16 + incl
                n += 1
            continue
        with open(fn, encoding='utf-8', errors='replace') as f:
            for ln, line in enumerate(f, 1):
                for rx in CHECK_RULES:
                    if rx.search(line):
                        print('%s:%d: %s' % (fn, ln, line.rstrip()[:120]))
                        bad += 1
                        break
    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    if len(sys.argv) >= 3 and sys.argv[1] == 'check':
        check(sys.argv[2:])
    elif len(sys.argv) >= 3 and sys.argv[1] == 'fix':
        fix(sys.argv[2:])
    elif len(sys.argv) == 2 and sys.argv[1] == 'text':
        text()
    elif len(sys.argv) == 4 and sys.argv[1] == 'pcap':
        pcap(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__ or 'usage: notime.py text | notime.py pcap in out')
