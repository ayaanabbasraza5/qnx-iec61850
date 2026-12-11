#!/usr/bin/env bash
# Host (Linux) unit tests of our own portable code, built with AddressSanitizer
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
