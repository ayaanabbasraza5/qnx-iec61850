#!/usr/bin/env python3
"""Build docs/demo/data.json for the web demo page from the committed evidence.

Every step of every scenario quotes one line from a file under evidence/.
The line is found by a fixed text it must contain; if a file or line is
missing, the script stops with an error, so the page never shows a line that
is not in the evidence. Tabs become spaces. No times are added: the evidence
files are already free of the clock times of events (scripts/notime.py), and the page shows
only the order of events.

Usage: scripts/build-demo-data.py           write docs/demo/data.json
       scripts/build-demo-data.py --check   exit 1 if the committed file is out of date
"""
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "demo", "data.json")
REPO = "https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/"

# Actors on the page's diagram: host, relay, guardA, net, guardB, breaker, slm, smon, and policy
# (the security policy, enforced by the kernel and io-sock; it has no box of its own).
# Each step: (actor, what happened in plain words, evidence file, text the quoted line contains,
#             breaker position after the step or None if unchanged).
SCENARIOS = [
    {
        "id": "trip",
        "button": "Inject a fault",
        "title": "A fault trips the relay and the breaker opens",
        "intro": "The operator writes a test current to the relay over MMS. The relay's protection "
                 "thread sees it above the pickup value, the relay sends a GOOSE trip through the "
                 "guards, and the breaker on the other guest opens.",
        "steps": [
            ("host", "Normal operation: the relay is not tripped and the breaker is closed.",
             "evidence/auth-on/demo-run.txt", "Normal operation: relay not tripped", "closed"),
            ("host", "The host writes 800 A to the relay's test input over MMS.",
             "evidence/auth-on/demo-run.txt", "Fault injected over MMS", None),
            ("relay", "The relay trips after its set delay and sends a GOOSE state change.",
             "evidence/relay-run-slog2.txt", "GOOSE state change sent stNum=2 trip=true", None),
            ("net", "On the wire: stNum goes from 1 to 2, sqNum starts again at 0, the trip value is True.",
             "evidence/relay-run-tshark.txt", "5\t2\t0\tTrue", None),
            ("breaker", "The breaker opens on the GOOSE trip.",
             "evidence/relay-run-breaker.txt", "breaker: OPEN (GOOSE trip stNum=2", "open"),
            ("host", "A close is refused while the trip is active; after the fault clears the operator "
                     "closes the breaker (select, then operate).",
             "evidence/auth-on/demo-run.txt", "Close refused while tripped", "closed"),
        ],
    },
    {
        "id": "replay",
        "button": "Replay an old trip",
        "title": "A captured trip frame is sent again",
        "intro": "An attacker on the GOOSE network captures the trip frame and sends it again later, "
                 "after the trip has been cleared. The library on its own accepted it.",
        "steps": [
            ("host", "Before the fix: the replayed frame (stNum 2, the breaker had seen 3) opened the breaker.",
             "evidence/replay-before.txt", "replayed trip frame (stNum 2 < 3) OPENED the breaker", "open"),
            ("host", "Now: the breaker is closed and has seen stNum 3. The same frame is sent again.",
             "evidence/replay-after.txt", "breaker has seen stNum 3", "closed"),
            ("guardB", "Guard B drops it: stNum 2 is older than the last state it passed.",
             "evidence/replay-after-logs.txt", "dropped GOOSE appId 0x3001 stNum 2 sqNum 0", None),
            ("breaker", "The breaker stays closed.",
             "evidence/replay-after.txt", "replayed trip frame (stNum 2 < 3) did not open the breaker", None),
            ("breaker", "With the guard's check turned off for the test, the breaker's own check still rejects it.",
             "evidence/replay-after.txt", "the breaker itself rejected the replay", None),
            ("guardB", "With authentication on, a captured signed trip still fails: the signature is valid, "
                       "but the replay check drops it.",
             "evidence/auth-test.txt", "on: captured signed trip (stNum 4) replayed: MAC ok", None),
        ],
    },
    {
        "id": "forged-off",
        "button": "Forged trip, authentication off",
        "title": "A forged trip with higher counters, authentication off",
        "intro": "The attacker builds a new trip frame with a very high stNum, so it looks newer than "
                 "anything the relay sent. Without authentication, nothing can tell it apart from a real one.",
        "steps": [
            ("host", "The forged frame (stNum 100000, no key) is sent with authentication off.",
             "evidence/auth-test.txt", "off, DOCUMENTED GAP: a forged trip with higher counters", "open"),
            ("guardB", "Worse, the real relay's frames now look old to guard B and are dropped.",
             "evidence/auth-test-logs.txt", "last passed stNum 100000 sqNum 0 (replay or old frame, 1 dropped", None),
            ("breaker", "The breaker hears nothing valid and raises its lost-GOOSE alarm.",
             "evidence/replay-after.txt", "after the forgery the real relay's frames (lower stNum) are dropped", None),
            ("relay", "Only a restart of the relay (stNum 1, newer header time) clears it.",
             "evidence/replay-after.txt", "relay restarted (stNum 1, sqNum 0, newer t): accepted again", None),
        ],
    },
    {
        "id": "forged-on",
        "button": "Forged trip, authentication on",
        "title": "The same forged trip, authentication on",
        "intro": "Both guards now add an HMAC-SHA256 value to every GOOSE frame they send and drop "
                 "frames without a valid one. This follows the idea of IEC 62351-6; it does not comply with it.",
        "steps": [
            ("guardA", "Both guards log the same key id: authentication is on.",
             "evidence/auth-on/demo-run.txt", "GOOSE authentication on in both guards", "closed"),
            ("host", "The forged frame (stNum 200000, no key) is sent.",
             "evidence/auth-test.txt", "on: forged trip, fresh higher counters (stNum 200000)", None),
            ("guardB", "Guard B drops it: the frame has no authentication extension.",
             "evidence/auth-test-logs.txt", "stNum 200000 sqNum 0 from 02:00:00:00:be:ef: no authentication extension", None),
            ("breaker", "The breaker stays closed and the real relay is not locked out.",
             "evidence/auth-test.txt", "on: after the forgery the real relay is not locked out", None),
            ("guardB", "A frame signed with a wrong key is dropped too.",
             "evidence/auth-test.txt", "on: forged trip signed with a wrong key", None),
            ("guardB", "So is a signed frame with one byte changed.",
             "evidence/auth-test.txt", "on: signed trip with one APDU byte changed", None),
            ("host", "Limit: anyone who holds the shared key can still forge a trip.",
             "evidence/auth-test.txt", "on, EXPECTED LIMIT: a forged trip signed with the right key", None),
        ],
    },
    {
        "id": "malformed",
        "button": "Malformed and flood frames",
        "title": "Broken frames and floods",
        "intro": "The attacker sends truncated, oversized and badly encoded frames, and floods the "
                 "network. A local program tries to send as the relay.",
        "steps": [
            ("guardB", "Truncated, oversized, bad-length and wrong-type frames and a flood: guard B and the "
                       "breaker keep running.",
             "evidence/replay-after.txt", "truncated, oversized, bad-ASN.1-length", None),
            ("guardB", "Guard B counts every malformed frame it drops.",
             "evidence/replay-after.txt", "guard B counted the malformed frames", None),
            ("guardA", "On guest A, root cannot send with the relay's APPID: the allowlist refuses it.",
             "evidence/replay-after.txt", "root writing the relay's APPID 0x3001 refused by the allowlist", None),
            ("guardA", "Fast writes are cut by the guard's rate limit.",
             "evidence/replay-after.txt", "1000 fast writes by root", None),
            ("guardB", "With authentication on, unsigned frames for a foreign APPID stop at the receive allowlist, "
                       "before any MAC is computed.",
             "evidence/auth-test.txt", "on: 2000 unsigned frames for foreign APPID 0x3999", None),
            ("guardB", "A flood of frames with a wrong MAC is cut by the receive rate limit before the MAC check.",
             "evidence/auth-test.txt", "on (-q 20): 1000 trip frames", None),
            ("breaker", "A real trip still opens the breaker after the attacks.",
             "evidence/replay-after.txt", "real trip after the attacks: fault (800 A) -> breaker opened", "open"),
        ],
    },
    {
        "id": "freeze",
        "button": "Freeze the guard",
        "title": "goose_guard hangs",
        "intro": "A test-only request makes goose_guard on guest A stop answering. QNX server-monitor "
                 "watches for a server that does not handle an unblock request in time.",
        "steps": [
            ("guardA", "The guard hangs on the test request.",
             "evidence/supervise-test.txt", "hung on the test request; goose_hang saw it end", None),
            ("smon", "server-monitor notices that the guard did not answer.",
             "evidence/supervise-slog2.txt", " timed out.", None),
            ("smon", "It kills the guard.",
             "evidence/supervise-slog2.txt", "Sent signal 9 to server", None),
            ("slm", "slm starts a new guard.",
             "evidence/supervise-test.txt", "guest A: slm started a new guard", None),
            ("relay", "The relay keeps running and reopens /dev/goose.",
             "evidence/supervise-slog2.txt", "relay: reopened /dev/goose (goose_guard restarted)", None),
            ("breaker", "A trip still opens the breaker.",
             "evidence/supervise-test.txt", "after the hung guard on A: fault (800 A) -> breaker opened", "open"),
        ],
    },
    {
        "id": "kill",
        "button": "Kill the relay",
        "title": "The relay is killed",
        "intro": "The relay is killed with SIGKILL three times. QNX slm restarts it each time.",
        "steps": [
            ("slm", "slm sees each death.",
             "evidence/selfheal.txt", "slm saw 3 deaths", None),
            ("slm", "The relay is started again each time.",
             "evidence/selfheal.txt", "relay started 4 times (1 + 3 restarts)", None),
            ("breaker", "The breaker accepts each restarted relay as a publisher restart (stNum 1, newer time).",
             "evidence/selfheal.txt", "breaker saw 3 publisher restarts", None),
            ("breaker", "No lost-GOOSE alarm: each restart finished within the time allowed to live.",
             "evidence/selfheal.txt", "no lost-GOOSE alarm on B", None),
            ("slm", "Limit: a relay that hangs instead of dying is not restarted; only the breaker's alarm shows it.",
             "evidence/supervise-test.txt", "relay stopped with SIGSTOP: slm did not restart it", None),
        ],
    },
    {
        "id": "intruder",
        "button": "Root tries raw Ethernet",
        "title": "A root process tries to use raw Ethernet",
        "intro": "The security policy gives every program its own type. Of the demo's programs only the "
                 "guard may open /dev/bpf, and a root process confined to another type is refused.",
        "steps": [
            ("policy", "The security policy refuses the open: a root process of type intruder_t has no channel "
             "to io-sock, so it cannot open /dev/bpf.",
             "evidence/secpol-test.txt", "intruder_t as root: /dev/bpf refused", None),
            ("policy", "The security policy refuses /dev/goose too: intruder_t has no channel to the guard.",
             "evidence/secpol-test.txt", "intruder_t as root: /dev/goose refused", None),
            ("relay", "The relay's own uid cannot open /dev/bpf either: the policy's access list for /dev/bpf "
             "does not name it.",
             "evidence/secpol-test.txt", "relay uid/type: /dev/bpf refused", None),
            ("guardA", "The guard refuses a frame that is not GOOSE.",
             "evidence/secpol-test.txt", "relay uid/type: non-GOOSE frame refused by guard", None),
        ],
    },
    {
        "id": "reboot",
        "button": "Reboot",
        "title": "Guest B reboots, authentication on",
        "intro": "Shared memory does not survive a reboot. With authentication on, the guard also saves its "
                 "replay state to a file with an HMAC and loads it at the next boot.",
        "steps": [
            ("guardB", "Development image: after the reboot, guard B loads the state file before any relay frame.",
             "evidence/auth-test.txt", "B rebooted: guard B loaded the state file", None),
            ("host", "A captured old signed trip, sent before the relay's next frame, is dropped.",
             "evidence/auth-test.txt", "B rebooted: captured signed trip (stNum 4) replayed before any relay frame", None),
            ("breaker", "The running relay's frames are accepted.",
             "evidence/auth-test.txt", "B rebooted, relay kept running", "closed"),
            ("guardB", "Both guests rebooted: the restarted relay is accepted.",
             "evidence/auth-test.txt", "both rebooted: the relay's restart (stNum 1, sqNum 0, newer t) accepted", None),
            ("guardB", "Hardened image, called prod in the scripts (no login, everything started at boot): the console shows the "
             "state file loaded.",
             "evidence/prod-console-b-reboot.txt", "replay state file /data/demo/guard/replay.state: 1 APPID(s) loaded", None),
            ("breaker", "A real trip still opens the breaker after the reboot.",
             "evidence/prod-test.txt", "after the reboot a real trip still opens the breaker", "open"),
        ],
    },
]


def find_line(path, needle, cache={}):
    """The quoted line, and the column names if it is a row of a tshark table."""
    if path not in cache:
        with open(os.path.join(ROOT, path), encoding="utf-8") as f:
            cache[path] = f.read().splitlines()
    lines = cache[path]
    for i, line in enumerate(lines):
        if needle in line:
            return " ".join(line.split()), columns(lines, i)   # tabs and padding become single spaces
    raise SystemExit(f"build-demo-data: '{needle}' not found in {path}")


def columns(lines, i):
    """Column names for a tab-separated row of bare values: the nearest line
    above it that starts with "frame.number" and has the same number of
    tab-separated fields. None for any other line, so labels are shown only
    where the evidence file itself names the columns."""
    row = lines[i].split("\t")
    if len(row) < 2 or not row[0].isdigit():
        return None
    for head in reversed(lines[:i]):
        cols = head.split("\t")
        if cols[0] == "frame.number":
            return cols if len(cols) == len(row) else None
    return None


def sha256(path):
    with open(os.path.join(ROOT, path), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def build():
    files = set()
    out = {
        "note": "Taken from test runs on QNX 8.0 in QEMU. Built by scripts/build-demo-data.py "
                "from the files in evidence/; each step quotes one line of one file.",
        "repo": REPO,
        "scenarios": [],
    }
    for sc in SCENARIOS:
        steps = []
        for actor, text, path, needle, breaker in sc["steps"]:
            files.add(path)
            line, cols = find_line(path, needle)
            step = {"actor": actor, "text": text, "file": path, "line": line}
            if cols:
                step["cols"] = cols
            if breaker:
                step["breaker"] = breaker
            steps.append(step)
        out["scenarios"].append({k: sc[k] for k in ("id", "button", "title", "intro")} | {"steps": steps})
    out["files"] = {p: sha256(p) for p in sorted(files)}
    return json.dumps(out, indent=1, ensure_ascii=False) + "\n"


def main():
    data = build()
    if len(sys.argv) > 1 and sys.argv[1] == "--check":
        try:
            with open(OUT, encoding="utf-8") as f:
                old = f.read()
        except FileNotFoundError:
            old = ""
        if old != data:
            print("docs/demo/data.json is out of date: run scripts/build-demo-data.py")
            return 1
        print("docs/demo/data.json matches the evidence")
        return 0
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(data)
    print(f"wrote {os.path.relpath(OUT, ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
