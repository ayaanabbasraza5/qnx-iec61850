#!/usr/bin/env bash
# Hardening check of the project's QNX binaries: qchecksec from the
# SDP, plus the fortified libc functions each binary imports.
# qchecksec reads FORTIFY from a .QNX.command.line section; qcc's
# -frecord-gcc-switches writes .GCC.command.line, so qchecksec prints
# "FORTIFY unknown" for these binaries. The script records two other signs instead: the
# __*_chk functions each binary imports (none before the change; the QNX docs
# warn that this is not a reliable test on its own) and the -D_FORTIFY_SOURCE=2
# flag recorded in the binary. (qchecksec's help says --nocolor; the script
# accepts only --no-color.)
# QNX 8.0 "Compiler defenses" page: qcc uses -fstack-protector-strong and PIE by
# default, links with full RELRO, and _FORTIFY_SOURCE=2 needs optimisation.
# Usage: scripts/hardening-check.sh     Writes evidence/hardening.txt.
set -uo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh >/dev/null
APPS="$WORK/build/apps-qnx"
OUT=evidence/hardening.txt
FAILS=0
{
  echo "# $(date -u +%F) hardening of our QNX x86_64 binaries ($APPS, built by scripts/build-apps.sh qnx)"
  echo "## qchecksec (SDP tool)"
  for b in relay breaker goose_guard net_probe mmsctl; do
      qchecksec --no-color --file="$APPS/$b" 2>&1 | sed "s|$APPS/||; s| \[\]$||"
  done | awk 'NR == 1 || !/^RELRO/'
  echo
  echo "## fortified libc functions imported (present only with _FORTIFY_SOURCE)"
  for b in relay breaker goose_guard net_probe mmsctl; do
      printf '%-12s %s\n' "$b" "$(ntox86_64-readelf --dyn-syms -W "$APPS/$b" | grep -o '__[a-z_]*_chk' | grep -v stack | sort -u | tr '\n' ' ')"
  done
  echo
  echo "## recorded compile flags (relay)"
  ntox86_64-readelf -p .GCC.command.line "$APPS/relay" | grep -o '\-D_FORTIFY_SOURCE=[0-9]\|-Werror=format-security\|-fstack-protector[a-z-]*' | sort -u
} > "$OUT"
for b in relay breaker goose_guard; do
    grep -E "^Full RELRO +Canary found +PIE enabled +NX enabled .* $b\$" "$OUT" >/dev/null || { echo "missing protection: $b"; FAILS=1; }
    grep -E "^$b +__" "$OUT" >/dev/null || { echo "no fortified imports: $b"; FAILS=1; }
done
scripts/notime.py fix "$OUT"   # also replaces the home folder with ~
cat "$OUT"
[ "$FAILS" = 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
