#!/usr/bin/env bash
# Static analysis of the project's own code.
#   cppcheck 2.x over apps/ and tests/ (all of the project's C code), and over the
#   library files the patches change.
#   gcc -fanalyzer: the host-buildable files with the host gcc; with the SDP
#   (QNX_SDP set or ~/qnx800 present) also every app file with qcc (gcc 12.2).
# Usage: scripts/static-check.sh       Writes evidence/static-check.txt.
# Exit 0 if cppcheck reports no error/warning and the analyzer prints no warning.
set -uo pipefail
cd "$(dirname "$0")/.."
WORK="${QNX_WORK:-$HOME/qnx-work}"
SRC="$WORK/src/libiec61850-1.6.2.1"
QNX_SDP="${QNX_SDP:-$HOME/qnx800}"
OUT=evidence/static-check.txt
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
FAILS=0
IEC_INC=()
if [ -d "$SRC" ]; then
    for d in src/common/inc src/goose src/r_session src/iec61850/inc src/mms/inc src/logging hal/inc; do IEC_INC+=(-I"$SRC/$d"); done
fi

{
  echo "# $(date -u +%F) static analysis: cppcheck $(cppcheck --version | cut -d' ' -f2), gcc -fanalyzer"
  echo
  echo "## cppcheck: apps/ and tests/ (warning, style, performance, portability)"
} > "$OUT"
cppcheck --quiet --enable=warning,style,performance,portability --inline-suppr \
         --std=c99 -D__QNX__ -D__QNXNTO__ --suppress=missingIncludeSystem --suppress=missingInclude \
         --template='{file}:{line}: {severity}: {message} [{id}]' \
         -I apps/goose-guard -I apps/relay apps tests 2> "$TMP/cppcheck.txt"
cat "$TMP/cppcheck.txt" >> "$OUT"
NW=$(grep -cE ': (error|warning):' "$TMP/cppcheck.txt")
NS=$(grep -cE ': (style|performance|portability):' "$TMP/cppcheck.txt")
echo "cppcheck: $NW error/warning, $NS style/performance/portability" >> "$OUT"
[ "$NW" -eq 0 ] || FAILS=$((FAILS + 1))

if [ -d "$SRC" ]; then
    echo >> "$OUT"; echo "## cppcheck: library files changed by our patches" >> "$OUT"
    FILES=$(grep -h '^+++ b/' patches/*.patch | sed 's|^+++ b/||; s|\t.*||' | grep '\.c$' | sort -u | sed "s|^|$SRC/|")
    # shellcheck disable=SC2086
    cppcheck --quiet --enable=warning,portability --std=c99 --suppress=missingIncludeSystem --suppress=missingInclude \
             --template='{file}:{line}: {severity}: {message} [{id}]' "${IEC_INC[@]}" $FILES 2> "$TMP/cppcheck-lib.txt"
    sed "s|$SRC/||" "$TMP/cppcheck-lib.txt" >> "$OUT"
    echo "cppcheck (patched library files, recorded, not a pass criterion): $(grep -cE ': (error|warning):' "$TMP/cppcheck-lib.txt") error/warning" >> "$OUT"
fi

echo >> "$OUT"; echo "## gcc -fanalyzer, host gcc: host-buildable files" >> "$OUT"
for f in apps/goose-guard/goose_hdr.c tests/test_goose_hdr.c apps/goose-guard/goose_auth.c \
         apps/goose-guard/goose_mac_openssl.c tests/test_goose_auth.c apps/goose-guard/goose_state.c \
         tests/test_goose_state.c; do
    gcc -std=c99 -fanalyzer -Wall -Wextra -I apps/goose-guard -c "$f" -o "$TMP/x.o" 2>> "$TMP/an-host.txt"
done
if [ ${#IEC_INC[@]} -gt 0 ]; then
    gcc -std=c99 -fanalyzer -Wall -Wextra "${IEC_INC[@]}" -I"$WORK/build/host/config" -c apps/relay/mmsctl.c -o "$TMP/x.o" 2>> "$TMP/an-host.txt"
fi
cat "$TMP/an-host.txt" >> "$OUT"
NA=$(grep -c -E 'warning:|error:' "$TMP/an-host.txt")
echo "gcc -fanalyzer (host): $NA warnings or compile errors" >> "$OUT"
[ "$NA" -eq 0 ] || FAILS=$((FAILS + 1))

if [ -f "$QNX_SDP/qnxsdp-env.sh" ] && [ ${#IEC_INC[@]} -gt 0 ]; then
    echo >> "$OUT"; echo "## gcc -fanalyzer, qcc (gcc 12.2, QNX x86_64): every app file" >> "$OUT"
    # shellcheck disable=SC1091
    source "$QNX_SDP/qnxsdp-env.sh" >/dev/null
    for f in apps/relay/*.c apps/goose-guard/*.c apps/goose-demo/*.c; do
        qcc -Vgcc_ntox86_64 -std=gnu99 -D_QNX_SOURCE -Wall -Wextra -Wp,-D_FORTIFY_SOURCE=2 -O2 -fanalyzer \
            "${IEC_INC[@]}" -I"$WORK/build/qnx/config" -I apps/goose-guard -I apps/relay \
            -c "$f" -o "$TMP/x.o" 2>> "$TMP/an-qnx.txt"
    done
    sed "s|$QNX_SDP|\$QNX_SDP|g" "$TMP/an-qnx.txt" >> "$OUT"
    NQ=$(grep -c 'warning:' "$TMP/an-qnx.txt")
    NE=$(grep -c 'error:' "$TMP/an-qnx.txt")
    echo "gcc -fanalyzer (qcc): $NQ warnings, $NE files that did not compile" >> "$OUT"
    [ "$NQ" -eq 0 ] && [ "$NE" -eq 0 ] || FAILS=$((FAILS + 1))
fi
scripts/notime.py fix "$OUT"
grep -E '^(cppcheck|gcc -fanalyzer)' "$OUT"
[ "$FAILS" -eq 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL (see $OUT)"; exit 1; }
