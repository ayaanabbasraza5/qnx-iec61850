#!/usr/bin/env bash
# Fuzz the patched libiec61850 on the Linux host with libFuzzer +
# AddressSanitizer + UndefinedBehaviorSanitizer (review item T1), using the
# fuzz targets upstream ships in fuzz/ (no new targets):
#   fuzz_goose_subscriber, fuzz_mms_decode, fuzz_mms_server_decode_mms_pdu,
#   fuzz_acse_parse, fuzz_pres_userdata
# fuzz_goose_subscriber starts from the GOOSE frames in evidence/*.pcap.
# Regression inputs: tests/fuzz-regress/goose-*.bin (fuzz_goose_subscriber),
# mms-*.bin (fuzz_mms_decode). Each is run once before fuzzing and must pass.
# fuzz_mms_server_decode_mms_pdu builds a server model for every input and is
# slow, so it gets 1/40 of the runs.
# The library is the same patched source as the QNX build (patches 0001-0007),
# compiled for Linux with clang. Upstream has no build files for fuzz/; this
# script builds the targets itself.
#
# Usage: scripts/fuzz.sh [runs-per-target]      default 1000000
#        FUZZ_TARGETS="fuzz_mms_decode ..." to run only some
# Corpus and crash files: $WORK/fuzz/<target>/. Summary (runs, coverage,
# crashes; no times or rates): evidence/fuzz-summary.txt.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO="$PWD"
WORK="${QNX_WORK:-$HOME/qnx-work}"
SRC="$WORK/src/libiec61850-1.6.2.1"
LIB="$WORK/build/fuzz-lib"
OUTD="$WORK/fuzz"
RUNS="${1:-1000000}"
EV="${FUZZ_SUMMARY:-evidence/fuzz-summary.txt}"   # test-all.sh writes a short run to logs/
# -fno-sanitize=function: libiec61850 calls destructors through a cast to
# void (*)(void*) (LinkedList_destroyDeep and others). That is undefined
# behaviour in C but works on every ABI we know; with the check on, every
# target stops at its first call. Recorded as an upstream finding.
SAN="-fsanitize=address,undefined -fno-sanitize=function -fno-sanitize-recover=undefined"
CFLAGS_LIB="-g -O1 -fno-omit-frame-pointer -fsanitize=fuzzer-no-link $SAN"
UPSTREAM="fuzz_goose_subscriber fuzz_mms_decode fuzz_mms_server_decode_mms_pdu fuzz_acse_parse fuzz_pres_userdata"
TARGETS="${FUZZ_TARGETS:-$UPSTREAM}"
RUNID="run$(date -u +%Y%m%d%H%M%S)"   # crash files of this run: crashes/$RUNID-*

seed_goose() {   # seed_goose <corpus dir>: one file per GOOSE frame in evidence/*.pcap
    python3 -I - "$1" evidence/*.pcap <<'PY'
import os, struct, sys, hashlib
out = sys.argv[1]
for path in sys.argv[2:]:
    d = open(path, 'rb').read()
    end = '<' if d[:4] == b'\xd4\xc3\xb2\xa1' else '>' if d[:4] == b'\xa1\xb2\xc3\xd4' else None
    if end is None:
        continue
    off = 24
    while off + 16 <= len(d):
        n = struct.unpack_from(end + 'I', d, off + 8)[0]
        f = d[off + 16:off + 16 + n]
        off += 16 + n
        et = f[16:18] if f[12:14] == b'\x81\x00' else f[12:14]
        if et == b'\x88\xb8':
            open(os.path.join(out, hashlib.sha1(f).hexdigest()), 'wb').write(f)
PY
}

[ -d "$SRC" ] || scripts/fetch-upstream.sh
# Rebuild the library when the patched source is newer than the build.
if [ -f "$LIB/src/libiec61850.a" ] && [ -n "$(find "$SRC/src" -newer "$LIB/src/libiec61850.a" -name '*.c' | head -1)" ]; then
    cmake --build "$LIB" -j"$(nproc)" > "$WORK/fuzz-lib-build.log" 2>&1
fi
if [ ! -f "$LIB/src/libiec61850.a" ]; then
    cmake -S "$SRC" -B "$LIB" -DCMAKE_C_COMPILER=clang -DCMAKE_BUILD_TYPE=Debug \
          -DCMAKE_C_FLAGS="$CFLAGS_LIB" -DBUILD_EXAMPLES=OFF -DBUILD_TESTS=OFF \
          -DCONFIG_IEC61850_R_GOOSE=OFF -DCONFIG_IEC61850_R_SMV=OFF -DCONFIG_IEC61850_SNTP_CLIENT=OFF > "$WORK/fuzz-lib-cmake.log"
    cmake --build "$LIB" -j"$(nproc)" > "$WORK/fuzz-lib-build.log" 2>&1
fi
INC=(-I"$LIB/config")
while read -r d; do INC+=(-I"$d"); done < <(find "$SRC/src" "$SRC/hal/inc" -name '*.h' -not -path '*/vs/*' -printf '%h\n' | sort -u)   # src/vs: headers for MSVC
mkdir -p "$OUTD"

{
  echo "# $(date -u +%F) libFuzzer + ASan + UBSan on the Linux host, $RUNS runs per target"
  echo "# (fuzz_mms_server_decode_mms_pdu: $((RUNS / 40)) runs, see the script)"
  echo "# Library: libiec61850 v1.6.2.1 with patches $(ls patches/*.patch | sed "s|.*/\([0-9]*\)-.*|\1|" | tr "\n" " ")and clang $(clang -dumpversion). Upstream fuzz/ targets."
  echo "# Columns: target, runs done, coverage (edges), features, corpus files, crashes,"
  echo "# slow units (inputs libFuzzer flagged as slow; their times are not recorded here)."
  echo "# Rates and times are not recorded (see evidence/qnx-licence-check.txt)."
} > "$EV"

RFAIL=0
for t in $TARGETS; do
    D="$OUTD/$t"; mkdir -p "$D/corpus" "$D/crashes"
    case "$t" in fuzz_goose_*) seed_goose "$D/corpus" ;; esac
    r="$RUNS"; [ "$t" = fuzz_mms_server_decode_mms_pdu ] && r=$((RUNS / 40))
    # Upstream fuzz_goose_subscriber.c does not return a value from
    # LLVMFuzzerTestOneInput; build a copy that returns 0.
    awk -v t="$t" '/LLVMFuzzerTestOneInput/ {inf=1} inf && /^}$/ && t == "fuzz_goose_subscriber" {print "    return 0;"; inf=0} {print}' \
        "$SRC/fuzz/$t.c" > "$D/$t.c"
    clang -g -O1 -fsanitize=fuzzer $SAN "${INC[@]}" "$D/$t.c" \
          "$LIB/src/libiec61850.a" "$LIB/hal/libhal.a" -lpthread -lm -o "$D/$t" 2> "$D/build.log" || {
        echo "$t: does not build (see $D/build.log)" | tee -a "$EV"; continue; }
    case "$t" in fuzz_goose_subscriber) rg=goose ;; fuzz_mms_decode) rg=mms ;; *) rg="" ;; esac
    if [ -n "$rg" ] && ls "$REPO"/tests/fuzz-regress/$rg-*.bin >/dev/null 2>&1; then
        for f in "$REPO"/tests/fuzz-regress/$rg-*.bin; do
            if "$D/$t" "$f" > "$D/regress.log" 2>&1; then echo "$t regression $(basename "$f"): pass" | tee -a "$EV"
            else echo "$t regression $(basename "$f"): FAIL" | tee -a "$EV"; RFAIL=1; fi
        done
    fi
    set +e
    ( cd "$D" && ./"$t" -runs="$r" -artifact_prefix="crashes/$RUNID-" -print_final_stats=1 corpus > run.log 2>&1 )
    rc=$?
    set -e
    L="$D/run.log"
    done_runs=$(sed -n 's/^Done \([0-9]*\) runs.*/\1/p' "$L" | tail -1 || true)
    cov=$(grep -o 'cov: [0-9]*' "$L" | tail -1 | cut -d' ' -f2 || true)
    ft=$(grep -o 'ft: [0-9]*' "$L" | tail -1 | cut -d' ' -f2 || true)
    files=$(ls "$D/corpus" | wc -l)
    crashes=$(find "$D/crashes" -name "$RUNID-*" ! -name "$RUNID-slow-unit-*" | wc -l)
    slow=$(find "$D/crashes" -name "$RUNID-slow-unit-*" | wc -l)
    printf '%-34s runs=%-9s cov=%-6s ft=%-6s corpus=%-6s crashes=%s slow-units=%s rc=%s\n' \
           "$t" "${done_runs:-?}" "${cov:-?}" "${ft:-?}" "$files" "$crashes" "$slow" "$rc" | tee -a "$EV"
    if [ "$crashes" -gt 0 ] || [ "$rc" -ne 0 ]; then
        grep -m1 -E 'ERROR: (AddressSanitizer|libFuzzer)|runtime error' "$L" | sed 's/^/    /' | tee -a "$EV" || true
    fi
done
"$REPO/scripts/notime.py" fix "$EV"
[ "$RFAIL" = 0 ] || { echo "a regression input failed"; exit 1; }
