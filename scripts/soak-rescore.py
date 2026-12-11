#!/usr/bin/env python3
"""Re-score a soak-test output file with the current pass rules of scripts/soak-test.sh.

Used once, for the first 2-hour run (2026-12-11): its alarm rule was wrong, the
data was right. The same data is scored again; nothing is measured again.
Usage: scripts/soak-rescore.py RUN_FILE > evidence/soak-test.txt
Exit 0 if every rule passes.
"""
import re
import sys

MEM_SLACK_K = 64
lines = open(sys.argv[1]).read().splitlines()

planned = {}                          # cycle -> "program on X"
for l in lines:
    m = re.match(r"cycle (\d+): planned kill of (\S+) on ([AB]), restarted", l)
    if m:
        planned[int(m.group(1))] = (m.group(2), m.group(3))

fails, expected = [], []
for l in lines:
    m = re.match(r"FAIL  cycle (\d+): lost-GOOSE alarm count (\d+) -> (\d+)", l)
    if m:
        c = int(m.group(1))
        if c in planned:
            expected.append("cycle %d: lost-GOOSE alarm after the planned kill of %s on %s "
                            "(expected: no GOOSE while it restarts)" % (c, *planned[c]))
        else:
            fails.append("cycle %d: lost-GOOSE alarm without a planned kill" % c)
    elif l.startswith("FAIL"):
        fails.append(l[6:])

for l in lines:
    m = re.match(r"(\S+): (\d+) -> (\d+) \(\d+ samples\)", l)
    if m and int(m.group(3)) > int(m.group(2)) + MEM_SLACK_K:
        fails.append("memory of %s grew from %s to %s KB" % m.groups())

summary = next((l for l in lines if l.startswith("cycles:")), "")
m = re.match(r"cycles: (\d+), trip cycles passed: (\d+), planned kills: (\d+), unplanned restarts: (\d+)", summary)
if not m:
    fails.append("no summary line in the run file")
else:
    ncyc, trips, kills, unplanned = map(int, m.groups())
    if trips != ncyc:
        fails.append("trip cycles passed %d of %d" % (trips, ncyc))
    if unplanned:
        fails.append("%d unplanned restarts" % unplanned)

brk = next((l for l in lines if l.startswith("last breaker summary")), "")
s = re.search(r"sequenceErrors=(\d+)", brk)
gkills = sum(1 for p in planned.values() if p[0] == "goose_guard")
if not s or int(s.group(1)) > gkills:
    fails.append("breaker sequence errors %s, more than the %d planned guard kills" % (s.group(1) if s else "unknown", gkills))

print("# NOTE: re-scored data. This is the first 2-hour soak run (logs/soak-run1.txt, not in git).")
print("# Its lost-GOOSE alarm rule was wrong and was corrected AFTER the run (docs/DECISIONS.md);")
print("# the same data was then scored again with the corrected rule by scripts/soak-rescore.py.")
print("# Nothing was measured again. A fresh full run with the fixed scripts/soak-test.sh is planned")
print("# for the final clean-clone re-run.")
print("#")
for l in lines:
    if not l.startswith("FAIL"):
        print(l)
print()
print("## re-scored with the corrected rule")
for e in expected:
    print("expected  " + e)
for f in fails:
    print("FAIL  " + f)
print("alarms after planned kills: %d, failures: %d" % (len(expected), len(fails)))
print("RESULT: " + ("PASS" if not fails else "FAIL"))
sys.exit(1 if fails else 0)
