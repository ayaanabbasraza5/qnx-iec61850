#!/usr/bin/env bash
# Run every check this machine can run, and print a pass/fail table.
#
# Usage: scripts/test-all.sh [tier]     tier 1, 2 or 3; default: the highest
#                                      tier scripts/preflight.sh finds
#   1  no QNX SDP: host build and the 25-check self-test of the patched
#      library on Linux, host unit tests, static analysis, secret scan, a
#      short fuzz run, re-decode of the committed captures, evidence checks
#   2  SDP only: tier 1 + cross-builds for QNX x86_64 and aarch64le, and the
#      hardening check of the QNX binaries
#   3  full: tier 2 + QNX images and every QEMU test (two guests; this rewrites
#      the files in evidence/ with the new run)
# Logs: logs/test-all-<step>.log. Exit 0 only if every step passed.
# GOOSE authentication (docs/GOOSE_AUTH.md): the development-image tests run
# without it unless GOOSE_AUTH=1; the production images (step prod) have it
# on by default (GOOSE_AUTH=0 turns it off there too).
# GOOSE_AUTH=1 runs every guard with the optional GOOSE authentication on.
# The evidence files this run writes or changes are then moved to
# evidence/auth-on/ and the committed files in evidence/ are restored, so
# evidence/ keeps the run with authentication off on the development image
# (and the production images with their default, on). Needs a clean evidence/.
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p logs
TIER="${1:-$(scripts/preflight.sh | sed -n 's/^Highest tier available: \([0-9]\).*/\1/p')}"
[[ "$TIER" =~ ^[123]$ ]] || { echo "usage: $0 [1|2|3]  (preflight found tier ${TIER:-0})"; exit 1; }
WORK="${QNX_WORK:-$HOME/qnx-work}"
ROWS=(); FAILS=0
AUTH="${GOOSE_AUTH:-0}"
evidence_changes() { git status --porcelain --untracked-files=all -- evidence | grep -v ' evidence/auth-on/' || true; }
if [ "$AUTH" = 1 ] && [ -n "$(evidence_changes)" ]; then
    echo "GOOSE_AUTH=1 needs a clean evidence/ (commit or restore first):"; evidence_changes; exit 1
fi

step() {   # step <name> <command...>
    local name=$1; shift
    local log="logs/test-all-$name.log"
    printf '%-14s ... ' "$name"
    if "$@" > "$log" 2>&1; then r=PASS; else r=FAIL; FAILS=$((FAILS + 1)); fi
    local detail; detail=$(grep -E 'RESULT|pass, |SUMMARY|steps ok|Build OK' "$log" | tail -1 | cut -c1-60)
    echo "$r"
    ROWS+=("$(printf '%-14s %-5s %s' "$name" "$r" "$detail")")
}

redecode_check() {   # decode the committed GOOSE captures again; frame counts must match
    local f n0 n1 rc=0
    for f in goose-1guest goose-2guest relay-run selfheal prod auth-test; do
        [ -f "evidence/$f.pcap" ] || continue
        if grep -q '^## GOOSE frames:' "evidence/$f-tshark.txt" 2>/dev/null; then
            n0=$(grep -m1 '^## GOOSE frames:' "evidence/$f-tshark.txt")
            n1=$(scripts/decode-goose-pcap.sh "evidence/$f.pcap" | grep -m1 '^## GOOSE frames:')
        else   # relay-test and selfheal-test print a frame table (selfheal: restart frames only)
            flt=goose; [ "$f" = selfheal ] && flt='goose.stNum==1 && goose.sqNum==0'
            n0="$(grep -cP '^\d+\t' "evidence/$f-tshark.txt") table rows"
            n1="$(tshark -r "evidence/$f.pcap" -Y "$flt" 2>/dev/null | wc -l) table rows"
            # the header records the pcap's sha256: it must be the committed pcap
            grep -q "sha256 $(sha256sum "evidence/$f.pcap" | cut -c1-64)" "evidence/$f-tshark.txt" || n1="$n1, sha256 differs"
        fi
        echo "$f: committed '$n0', now '$n1'"
        [ -n "$n1" ] && [ "$n0" = "$n1" ] || rc=1
    done
    [ $rc = 0 ] && echo "RESULT: PASS" || echo "RESULT: FAIL"
    return $rc
}

echo "qnx-iec61850 test-all, tier $TIER"
# Tier 1
[ -d "$WORK/src/libiec61850-1.6.2.1" ] || step fetch scripts/fetch-upstream.sh
step lib-host      scripts/build-libiec61850.sh host
step apps-host     scripts/build-apps.sh host
step host-selftest scripts/host-selftest.sh
step host-tests    scripts/host-tests.sh
command -v cppcheck >/dev/null && step static scripts/static-check.sh
if [ -x "$WORK/bin/gitleaks" ] || command -v gitleaks >/dev/null; then step secret-scan scripts/secret-scan.sh; fi
if command -v clang >/dev/null; then
    step fuzz-short env FUZZ_SUMMARY=logs/test-all-fuzz-summary.txt scripts/fuzz.sh 20000
fi
command -v tshark >/dev/null && step redecode redecode_check
step notime        bash -c 'scripts/notime.py check $(find evidence -type f | sort)'
# Tier 2
if [ "$TIER" -ge 2 ]; then
    step lib-qnx       scripts/build-libiec61850.sh qnx
    step apps-qnx      scripts/build-apps.sh qnx
    step aarch64       scripts/build-aarch64-check.sh
    step hardening     scripts/hardening-check.sh
fi
# Tier 3
if [ "$TIER" -ge 3 ]; then
    step image-dev     scripts/build-image.sh dev
    step selftest      bash -c 'source scripts/env.sh >/dev/null; scripts/start-qemu.sh && scripts/deploy-qnx.sh &&
                                ssh "${SSH_OPTS[@]}" root@127.0.0.1 "sh /data/iec61850/selftest.sh" > evidence/qnx-selftest.txt 2>&1;
                                rc=$?; scripts/stop-qemu.sh >/dev/null; scripts/notime.py fix evidence/qnx-selftest.txt;
                                tail -1 evidence/qnx-selftest.txt; grep -q "0 failed" evidence/qnx-selftest.txt && [ $rc = 0 ]'
    step mms-demo      scripts/mms-demo.sh
    step goose-1guest  scripts/goose-1guest.sh
    step goose-2guest  scripts/goose-2guest.sh
    step relay         scripts/relay-test.sh
    step selfheal      scripts/selfheal-test.sh
    step secpol        scripts/secpol-test.sh
    step supervise     scripts/supervise-test.sh
    step replay        scripts/replay-test.sh after
    step auth          scripts/auth-test.sh
    step access        scripts/access-test.sh
    step demo          env DEMO_PAUSE=0 scripts/demo.sh
    step prod          scripts/prod-test.sh
fi

if [ "$AUTH" = 1 ]; then   # keep evidence/ as the authentication-off run
    mkdir -p evidence/auth-on
    evidence_changes | while read -r code path; do
        [ -f "$path" ] || continue
        mv "$path" "evidence/auth-on/$(basename "$path")"
        [ "$code" = "??" ] || git checkout -- "$path"
    done
    step notime-auth   scripts/notime.py check evidence/auth-on/*
fi

echo
[ "$AUTH" = 1 ] && echo "GOOSE authentication ON for every guard (GOOSE_AUTH=1); evidence of this run: evidence/auth-on/"
echo "Step           Result Detail"
printf '%s\n' "${ROWS[@]}"
echo
echo "$(( ${#ROWS[@]} - FAILS )) of ${#ROWS[@]} steps passed (tier $TIER)."
[ "$FAILS" -eq 0 ]
