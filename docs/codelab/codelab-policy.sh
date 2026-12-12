#!/usr/bin/env bash
# Make the codelab's security policy from the repository's policy/secpol.txt
# and check that it compiles (secpolcompile from the QNX SDP).
#
# Usage: docs/codelab/codelab-policy.sh [output-file]   (default ~/codelab/secpol.txt)
#
# Adds:
#   ethguard_t  uid 1201  the teaching resource manager: may open /dev/bpf, serves /dev/ethguard
#   sender_t    uid 1202  may write /dev/ethguard; has a channel to io-sock but
#                         the /dev/bpf ACL does not list its uid
#   group 1200  owner group of /dev/ethguard
# intruder_t (root, no channel to io-sock or the guard) is already in policy/secpol.txt.
#
# Demonstration only. Not for use in a real substation or any safety-related system.
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT="${1:-$HOME/codelab/secpol.txt}"
mkdir -p "$(dirname "$OUT")"
cp policy/secpol.txt "$OUT"

# 1. root's login may start the two programs with their types, uids and group.
sed -i \
    -e 's/^\(    settypeid:goose_guard_t,slm_t,breaker_t,intruder_t,relay_t\)/\1,ethguard_t,sender_t/' \
    -e 's/^\(    spawn_setuid:1101-1103\)/\1,1201-1202/' \
    -e 's/^\(    spawn_setgid:1100\)$/\1,1200/' \
    -e 's/^\(    channel_connect:slogger_t,devb_t,pipe_t,io_sock_t,goose_guard_t\)$/\1,ethguard_t/' \
    "$OUT"
# Types must be declared before rules use them: put them after intruder_t.
sed -i 's/^type intruder_t;.*/&\ntype ethguard_t;   # codelab\ntype sender_t;     # codelab/' "$OUT"
# 2. /dev/bpf: add uid 1201 to the ACL. Nobody else changes.
sed -i 's|^mount_point 33:33 { rw------- u:38:rw u:1101:rw } /dev/bpf;|mount_point 33:33 { rw------- u:38:rw u:1101:rw u:1201:rw } /dev/bpf;|' "$OUT"
# Stop if any edit did not apply (for example because policy/secpol.txt changed).
for want in 'type ethguard_t;' 'type sender_t;' 'intruder_t,relay_t,ethguard_t,sender_t' 'spawn_setuid:1101-1103,1201-1202' \
            'spawn_setgid:1100,1200' 'io_sock_t,goose_guard_t,ethguard_t' 'u:1201:rw } /dev/bpf;'; do
    grep -qF -- "$want" "$OUT" || { echo "edit not applied: $want"; exit 1; }
done

# 3. The rules of the new types and the owner, mode and ACL of /dev/ethguard.
cat >> "$OUT" <<'EOF'

# ==== Codelab additions (docs/codelab/codelab-policy.sh) ====

# The guard may attach exactly one path, and needs io-sock for /dev/bpf.
allow_attach ethguard_t {
    /dev/ethguard
};
allow ethguard_t self:ability {
    nonroot
    pathspace
    prot_exec
    map_fixed
    public_channel
    channel_connect:slogger_t,io_sock_t,devb_t
    network/jailroot
};

# The sender reaches io-sock (so the /dev/bpf ACL, not a missing channel,
# refuses it) and the guard.
allow sender_t self:ability {
    nonroot
    prot_exec
    map_fixed
    channel_connect:slogger_t,io_sock_t,devb_t,ethguard_t
};

# /dev/ethguard: owned by the guard's uid, the sender's uid may write.
mount_point 1201:1200 { rw------- u:1202:w } /dev/ethguard;
EOF

if command -v secpolcompile >/dev/null; then
    secpolcompile -o "$OUT.bin" "$OUT" && echo "policy compiles: $OUT"
    rm -f "$OUT.bin"
else
    echo "secpolcompile not found (source qnxsdp-env.sh); policy written to $OUT, not compiled"
fi
