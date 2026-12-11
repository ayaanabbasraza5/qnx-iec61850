# Common settings for the QNX QEMU scripts. Source, don't run.
QNX_SDP="${QNX_SDP:-$HOME/qnx800}"
WORK="${QNX_WORK:-$HOME/qnx-work}"
VM_DIR="$WORK/vm"                 # mkqnximage output (not in git)
SSH_KEY="$WORK/ssh/id_ed25519"    # dedicated key for the guest (not in git)
SSH_PORT="${SSH_PORT:-2222}"      # host port forwarded to guest :22
MMS_PORT="${MMS_PORT:-10102}"     # host port forwarded to guest :102 (MMS)
VM_RAM="${VM_RAM:-1G}"
VM_CPUS="${VM_CPUS:-2}"

# shellcheck disable=SC1091
source "$QNX_SDP/qnxsdp-env.sh" >/dev/null

SSH_OPTS=(-i "$SSH_KEY" -p "$SSH_PORT" -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)
SCP_OPTS=(-i "$SSH_KEY" -P "$SSH_PORT" -o StrictHostKeyChecking=no
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -O)
