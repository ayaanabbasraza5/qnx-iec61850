#!/usr/bin/env bash
# Check what this machine can run, and say which test tier is available.
#
#   Tier 1, no QNX SDP:  host build of the patched library and our host tools,
#                        host unit tests (ASan/UBSan), fuzzing, re-decoding the
#                        committed captures with tshark, evidence checks.
#   Tier 2, SDP only:    tier 1, plus cross-compiling the library and the apps
#                        for QNX 8.0 x86_64 and aarch64le.
#   Tier 3, full:        tier 2, plus building the QNX images (mkqnximage needs
#                        the SDP licence) and every test in two QEMU guests.
#
# Usage: scripts/preflight.sh     prints one line per check and the tier; exit 0
# Read-only: it installs and changes nothing.
set -uo pipefail
cd "$(dirname "$0")/.."
QNX_SDP="${QNX_SDP:-$HOME/qnx800}"
T1=1; T2=1; T3=1

row() { printf '%-5s %-22s %s\n' "$1" "$2" "$3"; }
have() { command -v "$1" >/dev/null 2>&1; }
ver() { "$@" 2>&1 | head -1 | cut -c1-60; }

echo "Preflight for qnx-iec61850 (read-only checks)"
for t in cmake gcc make patch curl git python3; do
    if have "$t"; then row ok "$t" "$(ver "$t" --version)"; else row MISS "$t" "needed for every tier"; T1=0; fi
done
if have clang; then row ok clang "$(ver clang --version) (fuzzing, host tests)"
else row warn clang "fuzzing and the clang host test need it; gcc host test still runs"; fi
if have tshark; then row ok tshark "$(ver tshark --version) (4.6 or newer decodes GOOSE data values)"
else row warn tshark "re-decoding the captures needs it"; fi
if have cppcheck; then row ok cppcheck "$(ver cppcheck --version)"; else row warn cppcheck "static analysis (optional)"; fi
GL="${QNX_WORK:-$HOME/qnx-work}/bin/gitleaks"; [ -x "$GL" ] || GL=$(command -v gitleaks 2>/dev/null)
if [ -n "$GL" ]; then row ok gitleaks "$("$GL" version 2>&1 | head -1)"
else row warn gitleaks "secret scan skipped without it (release v8.30.1 into \$QNX_WORK/bin, see README)"; fi

if [ -f "$QNX_SDP/qnxsdp-env.sh" ]; then
    # shellcheck disable=SC1091
    ( source "$QNX_SDP/qnxsdp-env.sh" >/dev/null 2>&1
      if command -v qcc >/dev/null; then
          SDPV=$(ls "$QNX_SDP/.packages/metadata/com.qnx.qnx800" 2>/dev/null | sort | tail -1)
          row ok "QNX SDP" "$QNX_SDP, baseline ${SDPV:-unknown}, qcc $(qcc -V 2>&1 | grep -m1 -oE '[0-9]+\.[0-9]+\.[0-9]+,gcc_ntox86_64' | cut -d, -f1)"
      else
          row MISS "QNX SDP" "qnxsdp-env.sh found but qcc is not on PATH"; exit 1
      fi ) || T2=0
    if [ -f "$QNX_SDP/target/qnx/usr/include/sys/neutrino.h" ]; then row ok "SDP target" "QNX 8.0 headers present"
    else row MISS "SDP target" "QNX headers not found under $QNX_SDP/target/qnx"; T2=0; fi
    if [ -x "$QNX_SDP/host/common/mkqnximage/mkqnximage" ] || [ -d "$QNX_SDP/host/common/mkqnximage" ]; then
        row ok mkqnximage "present (building an image also needs a valid SDP licence)"
    else row MISS mkqnximage "not in the SDP install"; T3=0; fi
else
    row MISS "QNX SDP" "no $QNX_SDP/qnxsdp-env.sh (set QNX_SDP); tiers 2 and 3 need it"
    T2=0
fi

if have qemu-system-x86_64; then row ok QEMU "$(ver qemu-system-x86_64 --version)"
else row MISS QEMU "qemu-system-x86_64 not found; tier 3 needs it"; T3=0; fi
if [ -w /dev/kvm ]; then row ok KVM "/dev/kvm is usable: guests run with hardware virtualisation"
else row warn KVM "no usable /dev/kvm: QEMU falls back to TCG (slower; the 2 s GOOSE TAL tests may fail)"; fi
if have ssh && have ssh-keygen; then row ok ssh "client and ssh-keygen present"
else row MISS ssh "tier 3 needs the ssh client and ssh-keygen"; T3=0; fi
if [ -f "${QNX_WORK:-$HOME/qnx-work}/ssh/id_ed25519" ]; then row ok "guest key" "present (made by scripts/build-image.sh)"
else row info "guest key" "not yet made; scripts/build-image.sh creates it"; fi

[ "$T2" = 1 ] || T3=0
[ "$T1" = 1 ] || { T2=0; T3=0; }
TIER=0; [ "$T1" = 1 ] && TIER=1; [ "$T2" = 1 ] && TIER=2; [ "$T3" = 1 ] && TIER=3
echo
echo "Highest tier available: $TIER   (run: scripts/test-all.sh $TIER)"
exit 0
