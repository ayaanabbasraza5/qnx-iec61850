#!/usr/bin/env bash
# aarch64le cross-build check (compile only): build the patched library
# (patches 0001-0008) and the project's programs for QNX 8.0 aarch64le with
# qcc -Vgcc_ntoaarch64le. Nothing here runs the binaries. The run on QNX 8.0
# aarch64le (the library's example test under qemu-system-aarch64) is
# scripts/arm-selftest.sh, evidence/arm-selftest.txt.
# Writes evidence/aarch64-build.txt (summary) and evidence/aarch64-build.log (full log).
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
EV=evidence
LOG="$EV/aarch64-build.log"
OUT="$EV/aarch64-build.txt"

{ scripts/build-libiec61850.sh qnx-aarch64le; scripts/build-apps.sh qnx-aarch64le; } > "$LOG" 2>&1
LIB="$WORK/build/qnx-aarch64le"
APPS="$WORK/build/apps-qnx-aarch64le"

{
  echo "# $(date -u +%F) aarch64le cross-build check (compile only). The run on QNX 8.0 aarch64le is evidence/arm-selftest.txt."
  echo "# toolchain: cmake/qnx800-aarch64le.cmake (qcc -Vgcc_ntoaarch64le); full log: evidence/aarch64-build.log"
  echo "# same patched source as the x86_64 build (upstream v1.6.2.1 + patches 0001-0008, see evidence/fetch-upstream.log)"
  echo
  echo "## Compiler"
  qcc -V 2>&1 | grep -E 'aarch64le' | head -3
  echo
  echo "## Warnings"
  echo "libiec61850 (upstream code): $(grep -c 'warning:' "$LOG" || true) lines with 'warning:' in the aarch64le log;" \
       "the x86_64 build log (evidence/qnx-build.log) has $(grep -c 'warning' "$EV/qnx-build.log" || true)"
  echo "the project's programs: $(sed -n '/apps-qnx-aarch64le/,$p' "$LOG" | grep -c 'warning:' || true) warnings (-Wall -Wextra)"
  echo
  echo "## Library"
  ls -l "$LIB/src/libiec61850.a" "$LIB/hal/libhal.a" | awk '{print $5, $9}'
  tmp=$(mktemp -d); ( cd "$tmp" && ntoaarch64-ar x "$LIB/src/libiec61850.a" && ntoaarch64-readelf -h "$(ls | head -1)" | grep -E 'Class|Machine' )
  rm -rf "$tmp"
  echo
  echo "## The project's programs (ELF header machine and interpreter)"
  for b in relay breaker goose_guard net_probe mmsctl goose_demo_pub goose_demo_sub; do
      printf '%-16s %s | %s\n' "$b" "$(ntoaarch64-readelf -h "$APPS/$b" | awk -F: '/Machine/ {gsub(/^ +/,"",$2); print $2}')" \
          "$(ntoaarch64-readelf -l "$APPS/$b" | grep -o 'interpreter: [^]]*')"
  done
  echo
  echo "## Upstream examples built for aarch64le"
  find "$LIB/examples" -type f -perm -u+x | wc -l
} | sed "s|$HOME|~|g" > "$OUT"
sed -i "s|$HOME|~|g" "$LOG"
scripts/notime.py fix "$OUT" "$LOG"
cat "$OUT"
