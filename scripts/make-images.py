#!/usr/bin/env python3
"""Render the Devpost thumbnail and gallery images (PNG, 3:2) from the
committed evidence files and docs/img/architecture.svg.

Each image is an SVG made here (terminal-style text quoted from one evidence
file, or the architecture diagram) and rendered to PNG with the system's
librsvg and cairo through ctypes, so no Python packages are needed.
Lines are found by a text they must contain; a missing line stops the script.
No logos, no trademarks' artwork, no times.

Usage: scripts/make-images.py            writes submission/images/*.png
Needs: librsvg-2.so.2, libcairo.so.2 (Ubuntu: librsvg2-2, libcairo2).
"""
import ctypes
import os
import sys
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "submission", "images")
W, H = 1500, 1000
MONO = "DejaVu Sans Mono, Menlo, Consolas, monospace"
SANS = "DejaVu Sans, Helvetica, Arial, sans-serif"
DISCLAIMER = "Demonstration only. Not for use in a real substation or any safety-related system."


def lines_of(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read().splitlines()


def pick(path, needles):
    """The first line of `path` containing each needle, in the order given."""
    text = lines_of(path)
    out = []
    for n in needles:
        for line in text:
            if n in line:
                out.append(" ".join(line.split()))
                break
        else:
            raise SystemExit(f"make-images: '{n}' not found in {path}")
    return out


def block(path, start, count):
    """`count` lines of `path` starting at the first line containing `start`."""
    text = lines_of(path)
    for i, line in enumerate(text):
        if start in line:
            return [l.replace("\t", "    ").rstrip() for l in text[i:i + count]]
    raise SystemExit(f"make-images: '{start}' not found in {path}")


def wrap(line, width):
    out = []
    while len(line) > width:
        cut = line.rfind(" ", 0, width)
        cut = cut if cut > width // 2 else width
        out.append(line[:cut])
        line = "    " + line[cut:].lstrip()
    out.append(line)
    return out


def terminal(title, subtitle, sections, source, size=19):
    """A dark terminal-style image. sections: list of (heading or None, [lines])."""
    width_chars = int((W - 120) / (size * 0.602))
    rows = []
    for heading, lines in sections:
        if heading:
            rows.append(("h", heading))
        for l in lines:
            for w in wrap(l, width_chars):
                color = "#9ae6b4" if w.startswith("PASS") else "#feb2b2" if w.startswith("FAIL") else "#e2e8f0"
                rows.append((color, w))
        rows.append(("gap", ""))
    lh = size * 1.45
    y0 = 200
    if y0 + lh * len(rows) > H - 100:
        raise SystemExit(f"make-images: '{title}' has too many lines ({len(rows)})")
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
           f'<rect width="{W}" height="{H}" fill="#f4f6fa"/>',
           f'<text x="60" y="78" font-family="{SANS}" font-size="40" font-weight="bold" fill="#1a202c">{escape(title)}</text>',
           f'<text x="60" y="120" font-family="{SANS}" font-size="22" fill="#4a5568">{escape(subtitle)}</text>',
           f'<rect x="40" y="150" width="{W - 80}" height="{H - 230}" rx="10" fill="#1a202c"/>']
    y = y0
    for kind, text in rows:
        if kind == "gap":
            y += lh * 0.5
            continue
        if kind == "h":
            svg.append(f'<text x="70" y="{y:.0f}" font-family="{MONO}" font-size="{size}" fill="#90cdf4">{escape(text)}</text>')
        else:
            svg.append(f'<text x="70" y="{y:.0f}" font-family="{MONO}" font-size="{size}" fill="{kind}" xml:space="preserve">{escape(text)}</text>')
        y += lh
    svg.append(f'<text x="60" y="{H - 44}" font-family="{SANS}" font-size="18" fill="#4a5568">Quoted from {escape(source)}, github.com/ayaanabbasraza5/qnx-iec61850</text>')
    svg.append(f'<text x="60" y="{H - 18}" font-family="{SANS}" font-size="18" fill="#4a5568">{escape(DISCLAIMER)}</text>')
    svg.append("</svg>")
    return "\n".join(svg)


def architecture():
    with open(os.path.join(ROOT, "docs", "img", "architecture.svg"), encoding="utf-8") as f:
        inner = f.read()
    inner = inner[inner.index("<svg"):]
    # Place the 1000x660 diagram on the 1500x1000 canvas under a title.
    inner = inner.replace('width="1000" height="660"', 'x="90" y="130" width="1320" height="871"', 1)
    return "\n".join([
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
        f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
        f'<text x="60" y="70" font-family="{SANS}" font-size="38" font-weight="bold" fill="#1a202c">Two QNX 8.0 guests: one program owns raw Ethernet</text>',
        f'<text x="60" y="108" font-family="{SANS}" font-size="21" fill="#4a5568">goose_guard is the only user of /dev/bpf; relay and breaker use /dev/goose; slm and server-monitor keep it running</text>',
        inner, "</svg>"])


def thumbnail():
    rows = pick("evidence/auth-on/demo-run.txt", ["Fault injected over MMS", "Breaker opened on the GOOSE trip",
                "Replayed old trip frame", "Forged trip, higher counters", "Done: 17 of 17 steps ok"])
    rows = [r.replace(". Logs: ~/qnx-work/demo", "") for r in rows]
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
           f'<rect width="{W}" height="{H}" fill="#1f3b73"/>',
           f'<text x="80" y="170" font-family="{SANS}" font-size="78" font-weight="bold" fill="#ffffff">IEC 61850 GOOSE</text>',
           f'<text x="80" y="260" font-family="{SANS}" font-size="78" font-weight="bold" fill="#ffffff">on QNX 8.0</text>',
           f'<text x="80" y="330" font-family="{SANS}" font-size="30" fill="#cbd5e0">libiec61850 port, relay and breaker demo, raw Ethernet behind a guard</text>',
           f'<rect x="60" y="380" width="{W - 120}" height="490" rx="12" fill="#1a202c"/>']
    y = 440
    for r in rows:
        for txt in wrap(r, 86):
            svg.append(f'<text x="95" y="{y}" font-family="{MONO}" font-size="26" fill="#9ae6b4" xml:space="preserve">{escape(txt)}</text>')
            y += 40
        y += 14
    svg.append(f'<text x="80" y="912" font-family="{SANS}" font-size="24" fill="#cbd5e0">Recorded run on QNX 8.0 in QEMU: evidence/auth-on/demo-run.txt</text>')
    svg.append(f'<text x="80" y="950" font-family="{SANS}" font-size="24" fill="#cbd5e0">{escape(DISCLAIMER)}</text>')
    svg.append("</svg>")
    return "\n".join(svg)


def images():
    yield "thumbnail", thumbnail()
    yield "01-architecture", architecture()
    yield "02-demo-run", terminal(
        "The demo, start to end", "GOOSE_AUTH=1 scripts/demo.sh: one line per step, pass/fail",
        [(None, [" ".join(l.split()).replace(". Logs: ~/qnx-work/demo", "") for l in lines_of("evidence/auth-on/demo-run.txt")
                 if l[:3].strip().rstrip(".").isdigit() or l.startswith("Done")])],
        "evidence/auth-on/demo-run.txt", size=18)
    yield "03-trip-on-the-wire", terminal(
        "The trip on the wire", "tshark decode of the capture on guest B's network card: stNum 1 to 2, sqNum back to 0, trip True",
        [("$ scripts/decode-goose-pcap.sh evidence/relay-run.pcap", block("evidence/relay-run-tshark.txt", "frame.number", 13)),
         ("relay log (slog2) and breaker log", pick("evidence/relay-run-slog2.txt", ["GOOSE state change sent stNum=2 trip=true"])
          + pick("evidence/relay-run-breaker.txt", ["breaker: OPEN (GOOSE trip stNum=2"]))],
        "evidence/relay-run-tshark.txt, relay-run-slog2.txt, relay-run-breaker.txt")
    yield "04-replay", terminal(
        "A replayed trip: before and after", "The same captured trip frame sent again after the trip was cleared",
        [("before: library only (scripts/replay-test.sh before)", pick("evidence/replay-before.txt", ["replayed trip frame (stNum 2 < 3) OPENED"])),
         ("after: goose_guard and the breaker check that counters move forward", pick("evidence/replay-after.txt", [
             "replayed trip frame (stNum 2 < 3) did not open", "goose_guard B dropped it with one log line",
             "the breaker itself rejected the replay"])
          + pick("evidence/replay-after-logs.txt", ["dropped GOOSE appId 0x3001 stNum 2 sqNum 0"]))],
        "evidence/replay-before.txt, replay-after.txt, replay-after-logs.txt")
    yield "05-forged-trip", terminal(
        "A forged trip: signing off, then on", "HMAC-SHA256 on every GOOSE frame (follows the idea of IEC 62351-6; not compliant)",
        [("signing off", pick("evidence/auth-test.txt", ["off, DOCUMENTED GAP: a forged trip"])),
         ("signing on", pick("evidence/auth-test.txt", ["on: both guards log \"authentication on\"",
                                                         "on: forged trip, fresh higher counters (stNum 200000)",
                                                         "on: after the forgery the real relay is not locked out",
                                                         "on: forged trip signed with a wrong key",
                                                         "on: signed trip with one APDU byte changed"])
          + pick("evidence/auth-test-logs.txt", ["no authentication extension"])),
         ("limit, stated plainly", pick("evidence/auth-test.txt", ["on, EXPECTED LIMIT"]))],
        "evidence/auth-test.txt, auth-test-logs.txt", size=18)
    yield "06-hung-guard", terminal(
        "A hung guard is killed and restarted", "QNX server-monitor and slm; the relay reconnects and a trip still works",
        [("scripts/supervise-test.sh", pick("evidence/supervise-test.txt", [
            "a guard started without -H refuses the test hang request", "hung on the test request; goose_hang saw it end",
            "guest A: server-monitor sent SIGKILL", "guest A: slm started a new guard",
            "guest A: relay kept running and reopened /dev/goose", "after the hung guard on A: fault (800 A) -> breaker opened"])),
         ("slog2", pick("evidence/supervise-slog2.txt", [" timed out.", "Sent signal 9 to server",
                                                         "relay: reopened /dev/goose"]))],
        "evidence/supervise-test.txt, supervise-slog2.txt", size=19)
    yield "07-security-policy", terminal(
        "Only the guard may touch raw Ethernet", "QNX security policy: each program has its own type; root of type intruder_t is refused",
        [("root (uid 0), type intruder_t", block("evidence/secpol-test.txt", "## Probe 1", 4)[1:]),
         ("relay's uid 1102, type relay_t", block("evidence/secpol-test.txt", "## Probe 2", 5)[1:]),
         ("policy/secpol.txt", pick("policy/secpol.txt", ["mount_point 33:33", "mount_point 1101:1100"]))],
        "evidence/secpol-test.txt, policy/secpol.txt")
    yield "08-test-all", terminal(
        "Every check in one run", "GOOSE_AUTH=1 scripts/test-all.sh 3: build, unit tests, fuzzing, QNX images, every QEMU test",
        [(None, [l.replace("Logs: ~/qnx-work/demo", "").rstrip() for l in block("evidence/auth-on/test-all.txt", "Step ", 32)])],
        "evidence/auth-on/test-all.txt", size=15)


def render(svg_text, png_path):
    rsvg = ctypes.CDLL("librsvg-2.so.2")
    cairo = ctypes.CDLL("libcairo.so.2")
    gobj = ctypes.CDLL("libgobject-2.0.so.0")

    class Rect(ctypes.Structure):
        _fields_ = [("x", ctypes.c_double), ("y", ctypes.c_double),
                    ("width", ctypes.c_double), ("height", ctypes.c_double)]

    rsvg.rsvg_handle_new_from_data.restype = ctypes.c_void_p
    rsvg.rsvg_handle_new_from_data.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_void_p]
    rsvg.rsvg_handle_render_document.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    cairo.cairo_image_surface_create.restype = ctypes.c_void_p
    cairo.cairo_create.restype = ctypes.c_void_p
    cairo.cairo_create.argtypes = [ctypes.c_void_p]
    cairo.cairo_surface_write_to_png.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    cairo.cairo_surface_write_to_png.restype = ctypes.c_int
    cairo.cairo_destroy.argtypes = [ctypes.c_void_p]
    cairo.cairo_surface_destroy.argtypes = [ctypes.c_void_p]
    gobj.g_object_unref.argtypes = [ctypes.c_void_p]

    data = svg_text.encode("utf-8")
    err = ctypes.c_void_p()
    h = rsvg.rsvg_handle_new_from_data(data, len(data), ctypes.byref(err))
    if not h:
        raise SystemExit(f"make-images: librsvg could not parse the SVG for {png_path}")
    surf = cairo.cairo_image_surface_create(1, W, H)   # CAIRO_FORMAT_RGB24: no alpha
    cr = cairo.cairo_create(surf)
    vp = Rect(0, 0, W, H)
    if not rsvg.rsvg_handle_render_document(h, cr, ctypes.byref(vp), ctypes.byref(err)):
        raise SystemExit(f"make-images: render failed for {png_path}")
    if cairo.cairo_surface_write_to_png(surf, png_path.encode()) != 0:
        raise SystemExit(f"make-images: cannot write {png_path}")
    cairo.cairo_destroy(cr)
    cairo.cairo_surface_destroy(surf)
    gobj.g_object_unref(h)


def main():
    os.makedirs(OUT, exist_ok=True)
    for name, svg in images():
        path = os.path.join(OUT, name + ".png")
        render(svg, path)
        print(os.path.relpath(path, ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
