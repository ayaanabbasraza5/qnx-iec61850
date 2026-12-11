# Common settings for the QNX QEMU scripts. Source, don't run.
QNX_SDP="${QNX_SDP:-$HOME/qnx800}"
WORK="${QNX_WORK:-$HOME/qnx-work}"
VM_DIR="$WORK/vm"                 # mkqnximage output (not in git)
SSH_KEY="$WORK/ssh/id_ed25519"    # dedicated key for the guest (not in git)
# GUEST=a (default) is the main guest (mkqnximage output); GUEST=b is a second guest
# that boots the same kernel image from its own copy of the disk ($WORK/vm-b).
# IMAGE=prod boots the production images instead ($WORK/vm-prod-a, $WORK/vm-prod-b,
# built by scripts/build-image.sh prod-a|prod-b): no sshd, slm starts the programs at boot.
GUEST="${GUEST:-a}"
IMAGE="${IMAGE:-dev}"
if [ "$IMAGE" = prod ]; then
    VM_DIR="$WORK/vm-prod-$GUEST"; STATE_DIR="${STATE_DIR:-$VM_DIR/output}"
fi
if [ "$GUEST" = b ]; then
    SSH_PORT="${SSH_PORT:-2223}"; MMS_PORT="${MMS_PORT:-10103}"; STATE_DIR="${STATE_DIR:-$WORK/vm-b}"
else
    SSH_PORT="${SSH_PORT:-2222}"; MMS_PORT="${MMS_PORT:-10102}"; STATE_DIR="${STATE_DIR:-$VM_DIR/output}"
fi
# SSH_PORT: host port -> guest :22; MMS_PORT: host port -> guest :102 (MMS)
# STATE_DIR: raw disk (disk-qemu), qemu.pid and console.log of this guest
VM_RAM="${VM_RAM:-1G}"
VM_CPUS="${VM_CPUS:-2}"

# shellcheck disable=SC1091
source "$QNX_SDP/qnxsdp-env.sh" >/dev/null

SSH_OPTS=(-i "$SSH_KEY" -p "$SSH_PORT" -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)
SCP_OPTS=(-i "$SSH_KEY" -P "$SSH_PORT" -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -O)

# MMS (ACSE) password for the relay and breaker: random, made once, kept in
# $WORK (not in git). mmsctl reads MMS_PASSWORD from the environment.
MMS_PW_FILE="$WORK/mms.pw"
if [ ! -s "$MMS_PW_FILE" ]; then
    mkdir -p "$WORK"
    ( umask 077; head -c 18 /dev/urandom | base64 | tr -d '/+=' > "$MMS_PW_FILE" )
fi
export MMS_PASSWORD="$(cat "$MMS_PW_FILE")"
