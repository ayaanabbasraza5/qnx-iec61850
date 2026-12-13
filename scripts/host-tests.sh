#!/usr/bin/env bash
# Host (Linux) unit tests of the project's own portable code, built with AddressSanitizer
# and UndefinedBehaviorSanitizer. Needs gcc or clang; no QNX SDP.
# Usage: scripts/host-tests.sh      (CC=clang to use clang)
set -euo pipefail
cd "$(dirname "$0")/.."
CC="${CC:-gcc}"
OUT="${QNX_WORK:-$HOME/qnx-work}/build/host-tests"
mkdir -p "$OUT"
FLAGS=(-std=c99 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-sanitize-recover=all
       -fno-omit-frame-pointer -Iapps/goose-guard)
"$CC" "${FLAGS[@]}" -o "$OUT/test_goose_hdr" tests/test_goose_hdr.c apps/goose-guard/goose_hdr.c
"$OUT/test_goose_hdr"

# Optional GOOSE authentication (docs/GOOSE_AUTH.md): goose_auth.c and the
# OpenSSL wrapper, linked to the system's OpenSSL 3 runtime (no headers
# needed). The key for the cross-check with the Python reference is made
# here, outside the repository, and removed afterwards.
"$CC" "${FLAGS[@]}" -o "$OUT/test_goose_auth" tests/test_goose_auth.c apps/goose-guard/goose_auth.c \
    apps/goose-guard/goose_mac_openssl.c -l:libcrypto.so.3
"$CC" "${FLAGS[@]}" -o "$OUT/test_goose_state" tests/test_goose_state.c apps/goose-guard/goose_state.c \
    apps/goose-guard/goose_mac_openssl.c -l:libcrypto.so.3
"$OUT/test_goose_state"
KD="${QNX_WORK:-$HOME/qnx-work}/goose-auth"
mkdir -p "$KD"
( umask 077; head -c 32 /dev/urandom > "$KD/unit.key" )
python3 scripts/inject/goose_auth_sample.py vector "$KD/unit.key" > "$OUT/goose_auth_vector.txt"
rc=0
"$OUT/test_goose_auth" "$KD/unit.key" "$OUT/goose_auth_vector.txt" || rc=$?
rm -f "$KD/unit.key"
find scripts/inject -name __pycache__ -type d -exec rm -rf {} +
exit $rc
