#!/usr/bin/env bash
# Secret scan with gitleaks (review item S6): the whole git history, then the
# working tree (tracked and untracked files, .gitignore respected).
# gitleaks: $QNX_WORK/bin/gitleaks (release binary, checksum-checked when
# downloaded), else gitleaks on PATH. The CI workflow runs the same history scan.
# Writes evidence/secret-scan.txt (findings redacted). Exit 1 on any finding.
set -uo pipefail
cd "$(dirname "$0")/.."
WORK="${QNX_WORK:-$HOME/qnx-work}"
GL="$WORK/bin/gitleaks"; [ -x "$GL" ] || GL=$(command -v gitleaks) || { echo "gitleaks not found"; exit 2; }
OUT=evidence/secret-scan.txt
{
  echo "# $(date -u +%F) gitleaks $("$GL" version) secret scan, findings redacted"
  echo "## git history: $(git rev-list --count HEAD) commits on $(git rev-parse --abbrev-ref HEAD)"
} > "$OUT"
"$GL" git --redact --no-banner --no-color -v . 2>&1 | sed -E 's/^[0-9:]+(AM|PM) //' | grep -v ' in [0-9.]*m\?s$' | sed -E 's/ in [0-9.]+(ms|s)$//' >> "$OUT"
R1=${PIPESTATUS[0]}
echo "## working tree" >> "$OUT"
"$GL" dir --redact --no-banner --no-color -v . 2>&1 | sed -E 's/^[0-9:]+(AM|PM) //' | sed -E 's/ in [0-9.]+(ms|s)$//' >> "$OUT"
R2=${PIPESTATUS[0]}
scripts/notime.py fix "$OUT"
grep -E 'leaks found|commits scanned|scanned' "$OUT"
[ "$R1" = 0 ] && [ "$R2" = 0 ] && echo "RESULT: PASS" || { echo "RESULT: FAIL"; exit 1; }
