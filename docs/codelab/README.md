# Guard raw Ethernet on QNX 8.0 with a resource manager and a security policy

**Demonstration project, not certified for use in a real substation or any safety-related system.**

Some industrial protocols, such as IEC 61850 GOOSE, do not use IP. They send raw Ethernet
frames, so a program that speaks them needs raw access to the network card. On QNX 8.0 that
access is the Berkeley Packet Filter device `/dev/bpf`, served by io-sock. Whoever can open
`/dev/bpf` can read every frame on the wire and send any frame they like.

In this codelab you put one small QNX resource manager between your programs and `/dev/bpf`,
and you use the QNX security policy (secpol) so that, of your programs, only that resource
manager can open `/dev/bpf`. A root process confined to another type is refused too.

**Time needed:** about an hour once QNX SDP 8.0 is installed.

**What you need:** a 64-bit Linux PC with hardware virtualisation (Ubuntu 24.04, native or in
WSL2 on Windows 11), sudo rights to install packages, and a myQNX account with a QNX SDP 8.0
licence (a free non-commercial licence is available).

**What you will learn:**

1. set up QNX SDP 8.0 on a Linux PC (native Ubuntu or Ubuntu in WSL2 on Windows 11);
2. build a QNX 8.0 image with `mkqnximage` and boot two QEMU guests on a shared network,
   without root on the host;
3. write a resource manager, `ethguard`, that owns `/dev/bpf` and serves `/dev/ethguard`, a
   device that passes only GOOSE frames;
4. add a security policy that runs each program as non-root with its own type;
5. show that a confined process is refused, even with uid 0.

At the end, guest A looks like this:

![Codelab setup: ethguard owns /dev/bpf and serves /dev/ethguard; the sender may write /dev/ethguard but not open /dev/bpf; a root process of type intruder_t reaches neither](../img/codelab.svg)

The code here is a cut-down version of `goose_guard` from the
[qnx-iec61850](https://github.com/ayaanabbasraza5/qnx-iec61850) project, where the full version
runs in a two-guest protection relay demo. Every step below was run as written on two fresh
QNX 8.0 guests, and the expected outputs are that run's real output
([`evidence/codelab-run.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/codelab-run.txt)).
The commands assume the folders `~/codelab` and `~/qnx-iec61850`.

Files in this folder:

| File | What it is |
|---|---|
| [`ethguard.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/docs/codelab/ethguard.c) | the teaching resource manager (under 200 lines with comments) |
| [`ethprobe.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/docs/codelab/ethprobe.c) | a test client: tries `/dev/bpf`, a GOOSE frame and a non-GOOSE frame |
| [`codelab-policy.sh`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/docs/codelab/codelab-policy.sh) | makes the codelab policy from the project's policy and compiles it |

## 1. Set up the host

You need a 64-bit Linux PC with hardware virtualisation. On Windows 11, use Ubuntu 24.04 in
WSL2; on many recent PCs WSL2 offers KVM to Linux (nested virtualisation). The `ls` below shows whether yours does.

Ubuntu 24.04's own tshark is 4.2; the project's decodes use 4.6 from the Wireshark stable PPA,
which the first line adds (as the project's CI does):

```bash
sudo add-apt-repository -y ppa:wireshark-dev/stable
sudo apt-get update
sudo apt-get install -y git qemu-system-x86 openssh-client tshark
ls -l /dev/kvm
```

If `/dev/kvm` exists but your user cannot open it, add yourself to the `kvm` group and log in
again:

```bash
sudo usermod -aG kvm "$USER"
```

Without KVM, QEMU falls back to TCG emulation. Everything still works, only more slowly.

Install QNX SDP 8.0 with QNX Software Center. You need a myQNX account and a licence (a free
non-commercial licence is available). Install it to `~/qnx800`, including the security policy
tools and the x86_64 QEMU target. Then load its environment in every new shell:

```bash
source ~/qnx800/qnxsdp-env.sh
qcc -V 2>&1 | head -3
which mkqnximage secpolcompile
```

Get the project (for the policy you start from) and this codelab:

```bash
git clone https://github.com/ayaanabbasraza5/qnx-iec61850 ~/qnx-iec61850
mkdir -p ~/codelab
```

## 2. Why raw Ethernet access is risky

GOOSE frames carry trip commands from a protection relay to a circuit breaker. On their own
they have no signature (adding one is the optional IEC 62351-6 extension), so a receiver
believes any frame with the right addresses and counters. A program that can open `/dev/bpf`
can therefore:

- send a forged trip frame and open a breaker;
- record a real trip and send it again later;
- read every frame on the network segment, not only its own.

By default, root can open `/dev/bpf`. If your protocol program runs as root, every bug in it,
and in the libraries it links, comes with those powers. The fix has two parts:

- **One small program owns the raw device.** It accepts only well-formed frames of the one type
  your application needs and writes its own source address. Everything else talks to it
  through a normal device file.
- **The security policy enforces it.** Each program gets its own type. Only the guard's type and
  uid may open `/dev/bpf`; a process whose type has no channel to io-sock cannot even reach
  `/dev/bpf`, whatever its uid.

## 3. The resource manager

Open [`ethguard.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/docs/codelab/ethguard.c). The parts that matter:

**Open `/dev/bpf` once, at start-up.** `openBpf()` opens the device and binds it to one
interface with `BIOCSETIF`. `BIOCSHDRCMPLT` tells BPF that the guard writes the full Ethernet
header itself.

**Serve a device with the QNX resource manager library.** `main()` creates a dispatch
structure, fills the default handlers with `iofunc_func_init()`, replaces only the write
handler, and attaches `/dev/ethguard`:

```c
dispatch_t* dpp = dispatch_create();
iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connectFuncs, _RESMGR_IO_NFUNCS, &ioFuncs);
ioFuncs.write = ioWrite;
...
secpol_resmgr_attach(NULL, dpp, &rattr, "/dev/ethguard", _FTYPE_ANY, 0,
                     &connectFuncs, &ioFuncs, &attr, &fromPolicy);
```

`secpol_resmgr_attach()` is the secpol-aware form of `resmgr_attach()`: if the policy has a
`mount_point` rule for the path, the device's owner, mode and access control list come from
the policy, not from the program. The `IOFUNC_PC_ACL` flag on the mount structure makes the
default open handler check that list.

**Check every frame in the write handler.** `ioWrite()` copies the client's bytes with
`resmgr_msgget()`, refuses anything that is not one GOOSE frame to a GOOSE multicast address
(`isGooseFrame()`), writes the guard's own MAC address as the source, and only then calls
`write()` on the BPF descriptor. A refused write returns `EINVAL` to the client. The middle of
`ioWrite()`, as it is in `ethguard.c`:

```c
    size_t n = _IO_WRITE_GET_NBYTES(msg);
    if (n > sizeof(frame) || resmgr_msgget(ctp, frame, n, sizeof(msg->i)) != (ssize_t) n)
        return EINVAL;
    if (!isGooseFrame(frame, n)) {
        fprintf(stderr, "ethguard: refused a %zu-byte write from pid %d: not a GOOSE frame\n", n,
                ctp->info.pid);
        return EINVAL;
    }
    memcpy(frame + 6, ifMac, 6);   /* the guard's address, whatever the client wrote */
    if (write(bpfFd, frame, n) != (ssize_t) n)
        return errno ? errno : EIO;
```

Build both programs on the host:

```bash
cd ~/qnx-iec61850/docs/codelab
qcc -Vgcc_ntox86_64 -Wall -Wextra -o ~/codelab/ethguard ethguard.c -lsocket -lsecpol
qcc -Vgcc_ntox86_64 -Wall -Wextra -o ~/codelab/ethprobe ethprobe.c
```

Both compile without warnings.

The full `goose_guard` adds a receive path (frames from BPF to every reader), a replay check,
a rate limit, an allowlist per writer, optional authentication and SCHED_FIFO priorities:
[`apps/goose-guard/goose_guard.c`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/apps/goose-guard/goose_guard.c).

## 4. The security policy

A QNX security policy lists types, what each type may do (abilities), which paths a type may
attach, and the owner and ACL of resource-manager paths. The usual way to write one is to boot
an image with `--secpol=open`, run your programs, read what they used from
`/dev/secpolgenerate/policy`, and then tighten it by hand. The project's
[`policy/secpol.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/policy/secpol.txt)
was made that way and already contains the rules for the system services. The script in this
folder starts from it and adds:

```text
type ethguard_t;
type sender_t;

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
allow sender_t self:ability {
    nonroot
    prot_exec
    map_fixed
    channel_connect:slogger_t,io_sock_t,devb_t,ethguard_t
};

mount_point 33:33 { rw------- u:38:rw u:1101:rw u:1201:rw } /dev/bpf;
mount_point 1201:1200 { rw------- u:1202:w } /dev/ethguard;
```

What each part does:

- `ethguard_t` (uid 1201) may attach exactly `/dev/ethguard` and connect to io-sock.
- `sender_t` (uid 1202) may connect to io-sock and to the guard. The `/dev/bpf` ACL does not
  list its uid, so it can write `/dev/ethguard` but not open `/dev/bpf`.
- The `/dev/bpf` rule keeps the owner 33:33 of the project's rule and adds uid 1201 to the ACL.
  uid 38 is the image's DHCP client, and `u:1101:rw` remains (1101 is the project's own guard
  and stays in the list).
- `intruder_t`, already in the project's policy, may connect only to the logger, the file
  system and pipes. No channel to io-sock means no `/dev/bpf` and no sockets, even as root.
- The script also lets root's login start the two programs with their types and uids
  (`settypeid`, `spawn_setuid`, `spawn_setgid`).

Make the policy and check that it compiles:

```bash
~/qnx-iec61850/docs/codelab/codelab-policy.sh ~/codelab/secpol.txt
```

Expected output:

```text
policy compiles: /home/you/codelab/secpol.txt
```

## 5. Build the image and boot two guests

`mkqnximage` builds a QEMU image from the SDP. `--secpol=secure` makes the kernel enforce the
policy from the first process on. `--build` makes mkqnximage rebuild the image, so the new
policy file is always used.

```bash
mkdir -p ~/codelab/vm && cd ~/codelab/vm
[ -f ~/codelab/id_ed25519 ] || ssh-keygen -q -t ed25519 -N '' -f ~/codelab/id_ed25519
mkqnximage --noprompt --type=qemu --arch=x86_64 --hostname=codelab --ip=dhcp \
    --ram=1G --cpu=2 --graphics=no \
    --users="root/$(head -c 18 /dev/urandom | base64 | tr -d '/+=')" \
    --ssh-ident=$HOME/codelab/id_ed25519.pub \
    --secpol=secure --policy=$HOME/codelab/secpol.txt --build
ls output/ifs.bin output/disk-qemu
```

Root gets a random password that is not stored; you log in with the ssh key only. Guest B's
disk is copied before guest A boots, so both start from the same clean image.

The two guests share a QEMU socket network: QEMU sends each guest's frames to a UDP multicast
group on 127.0.0.1, so no bridge, tap device or root is needed. QEMU records
everything guest B's second network card receives in a pcap file.

```bash
cd ~/codelab
cp vm/output/disk-qemu disk-b
KVM="-cpu max"; [ -w /dev/kvm ] && KVM="-enable-kvm -cpu host"
NET="socket,id=net1,mcast=230.0.0.1:12345,localaddr=127.0.0.1"

qemu-system-x86_64 $KVM -smp 2 -m 1G \
  -drive file=vm/output/disk-qemu,format=raw,if=ide \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 -device virtio-net-pci,netdev=net0 \
  -netdev $NET -device virtio-net-pci,netdev=net1,mac=52:54:00:61:85:0a \
  -kernel vm/output/ifs.bin -display none -serial file:a-console.log \
  -pidfile a.pid -daemonize

qemu-system-x86_64 $KVM -smp 2 -m 1G \
  -drive file=disk-b,format=raw,if=ide \
  -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2223-:22 -device virtio-net-pci,netdev=net0 \
  -netdev $NET -device virtio-net-pci,netdev=net1,mac=52:54:00:61:85:0b \
  -object filter-dump,id=dump1,netdev=net1,file=b.pcap \
  -kernel vm/output/ifs.bin -display none -serial file:b-console.log \
  -pidfile b.pid -daemonize
```

Wait for ssh, then bring up the second interface on both guests and copy the programs to
guest A:

```bash
S="ssh -i $HOME/codelab/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
until $S -p 2222 root@127.0.0.1 true 2>/dev/null; do sleep 2; done
until $S -p 2223 root@127.0.0.1 true 2>/dev/null; do sleep 2; done
$S -p 2222 root@127.0.0.1 'ifconfig vtnet1 up; mkdir -p /data/codelab'
$S -p 2223 root@127.0.0.1 'ifconfig vtnet1 up'
scp -i ~/codelab/id_ed25519 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -P 2222 \
    ethguard ethprobe root@127.0.0.1:/data/codelab/
```

## 6. Start the guard and test it

Start the guard on guest A under its own type and uid. `on -T type -u uid:gid` starts a
program with that security type and identity; the policy allows root's login to do this only
for the types and uids listed in step 4.

```bash
$S -p 2222 root@127.0.0.1 'on -T ethguard_t -u 1201:1200 /data/codelab/ethguard vtnet1 > /data/codelab/ethguard.log 2>&1 &'
$S -p 2222 root@127.0.0.1 'cat /data/codelab/ethguard.log; ls -l /dev/ethguard'
```

Expected (the date in the `ls` line will differ):

```text
ethguard: Demonstration only. Not for use in a real substation or any safety-related system.
ethguard: serving /dev/ethguard for vtnet1, owner 1201:1200 mode 620 (from the policy)
crw--w----+ 1 1201 1200 0,   1 2026-12-12 --:-- /dev/ethguard
```

The owner, group and access come from the `mount_point` rule in the policy, not from the
program. The `+` means the device has an access control list. Look at it, and at the one on
`/dev/bpf`:

```bash
$S -p 2222 root@127.0.0.1 'getfacl /dev/ethguard /dev/bpf'
```

```text
# file: /dev/ethguard
# owner: 1201
# group: 1200
# flags: ---
user::rw-
user:1202:-w-
group::---
mask::-w-
other::---

# file: /dev/bpf
# owner: 33
# group: 33
# flags: ---
user::rw-
user:38:rw-
user:1101:rw-
user:1201:rw-
group::---
mask::rw-
other::---
```

Only the guard's uid (1201) may read and write `/dev/ethguard`, and only the sender's uid
(1202) may write it; group 1200 gets nothing (`group::---`). The `w` that `ls` shows in the
group column is the ACL mask, not a group permission. On `/dev/bpf`, uid 1201 is the only
codelab uid in the list.

**The sender.** Run the probe with the sender's type and uid:

```bash
$S -p 2222 root@127.0.0.1 'on -T sender_t -u 1202:1200 /data/codelab/ethprobe'
```

Expected:

```text
ethprobe: uid 1202
open /dev/bpf O_RDWR: refused (Permission denied)
GOOSE frame to /dev/ethguard: sent
non-GOOSE frame to /dev/ethguard: refused (Invalid argument)
```

The sender reaches io-sock but the `/dev/bpf` ACL does not list its uid, so the open fails
with "Permission denied". The guard passes the GOOSE frame and refuses the other one; its log
(`cat /data/codelab/ethguard.log`) gains the line
`ethguard: refused a 60-byte write from pid ...: not a GOOSE frame`. The project's same test
with goose_guard and the relay's uid printed these lines
([`evidence/secpol-test.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/secpol-test.txt),
probe 2):

```text
open /dev/bpf O_RDWR: refused (Permission denied)
open /dev/goose O_WRONLY: ALLOWED
write non-GOOSE frame to /dev/goose: refused (Invalid argument)
```

**The confined root process.** Now run the same probe as root, but with the `intruder_t`
type:

```bash
$S -p 2222 root@127.0.0.1 'on -T intruder_t /data/codelab/ethprobe'
```

Expected:

```text
ethprobe: uid 0
open /dev/bpf O_RDWR: refused (Operation not permitted)
open /dev/ethguard O_WRONLY: refused (Operation not permitted)
open /dev/ethguard O_WRONLY: refused (Operation not permitted)
```

The line appears twice because the probe opens the device once for each frame.

uid 0 passes every ACL, but its type has no channel to io-sock or to the guard, so the kernel
refuses the connection before any file permission is checked. The project's run with
goose_guard printed (probe 1 in the same file):

```text
net_probe: pid ... uid 0 gid 0
open /dev/bpf O_RDWR: refused (Operation not permitted)
open /dev/goose O_WRONLY: refused (Operation not permitted)
```

**On the wire.** Stop the guests and decode what guest B received. Only the GOOSE frame from
the sender's run should be there, with guest A's MAC address as its source:

```bash
kill "$(cat ~/codelab/a.pid)" "$(cat ~/codelab/b.pid)"
tshark -r ~/codelab/b.pcap -Y 'eth.type == 0x88b8' -T fields -e eth.src -e eth.dst -e goose.appid
```

Expected: one line, the frame the sender wrote, with guest A's MAC as its source (the guard
wrote it) and APPID 0x3fff:

```text
52:54:00:61:85:0a	01:0c:cd:01:00:30	0x3fff
```

To check that the refused non-GOOSE frame never left guest A, list everything sent to the GOOSE
multicast address:

```bash
tshark -r ~/codelab/b.pcap -Y 'eth.dst == 01:0c:cd:01:00:30' -T fields -e eth.src -e eth.type
```

Expected: the same single frame, EtherType `0x88b8`. Guest B also received DHCP, ARP and IPv6
frames from guest A's MAC address; those are the guest's own network traffic, not the probe.

**Clean up.** Stop both guests if they still run, then remove `~/codelab` if you no longer
need the programs, the image, the key and the capture. QEMU deletes its pid file when it stops,
so after the `kill` line above the first command finds nothing to stop:

```bash
for g in a b; do [ -f ~/codelab/$g.pid ] && kill "$(cat ~/codelab/$g.pid)"; done
rm -rf ~/codelab
```

## 7. If something goes wrong

- **`ls -l /dev/kvm` finds nothing.** The PC or WSL2 offers no KVM. The `KVM=` line in step 5
  then picks `-cpu max`, and QEMU emulates the CPU (TCG): every step still works, only more
  slowly.
- **`codelab-policy.sh` prints `edit not applied: ...` and stops.** The script edits lines of
  `policy/secpol.txt` that it expects to find. Use the script and the policy from the same
  clone of the repository.
- **It prints `secpolcompile not found (source qnxsdp-env.sh)`.** The SDP environment is not
  loaded in this shell: run `source ~/qnx800/qnxsdp-env.sh` and the script again.
- **`ls output/ifs.bin output/disk-qemu` fails.** mkqnximage stopped; its output says why.
  Building an image needs a valid SDP licence and the x86_64 QEMU target packages.
- **The `until ... ssh` loop never ends.** Look at `~/codelab/a-console.log` and
  `b-console.log` to see how far the guest booted. If a QEMU from an earlier try still holds
  host port 2222 or 2223, the new one cannot start: stop the old one with
  `kill "$(cat ~/codelab/a.pid)" "$(cat ~/codelab/b.pid)"` and start again.
- **`ethguard.log` shows `ethguard: open /dev/bpf: Permission denied`.** The guard did not run
  as uid 1201, or the image does not hold the codelab policy. Check the `on -T ethguard_t -u
  1201:1200` line, and that the image was built from `~/codelab/secpol.txt` with `--build`.
- **`ethguard: interface vtnet1 not found`.** The guest names its second network card
  differently; `ifconfig -l` lists the names.
- **`ethguard: secpol_resmgr_attach /dev/ethguard: ...`.** The guard's type may not attach the
  path: it was started without `-T ethguard_t`, or the policy lacks the `allow_attach` rule.
- **`ls -l /dev/ethguard` shows mode 600 and `(default)` in the log line.** The policy has no
  `mount_point` rule for `/dev/ethguard`, so the device keeps the program's own settings.

## 8. What this does not cover

- The teaching guard only sends. The project's guard also receives through BPF and hands GOOSE
  frames to readers of `/dev/goose`, with a replay check.
- Root's own login (type `user_root_t`) needs io-sock for ssh, and io-sock serves `/dev/bpf` on
  the same channel, so a root login can still open `/dev/bpf`. Only a type without that channel
  is kept out. A deployed image would have no root login.
- If the guard hangs or dies, the writers have nothing to talk to. The project uses QNX slm to
  restart it and server-monitor to kill a hung guard.
- Raw-socket access through other paths (`/dev/netmap`, `network/rawsocket`) is not covered by
  this policy excerpt; check the full policy for the abilities each type has.

## What you learned

- A resource manager can own a device and offer a narrower one: `ethguard` holds `/dev/bpf`
  and serves `/dev/ethguard`, which passes only GOOSE frames and writes its own source address.
- `secpol_resmgr_attach()` and a `mount_point` rule let the policy, not the program, set a
  device's owner, mode and access control list.
- A type's `channel_connect` list decides which servers its processes can reach at all. A type
  without a channel to io-sock is refused `/dev/bpf` even as root.
- `on -T type -u uid:gid` starts a program with its own type and identity; `getfacl` and
  tshark show the result.

## Tested on

2026-12-13 (first run 2026-12-12): run end to end, commands as written, on Ubuntu 24.04 in WSL2
with KVM, QNX SDP 8.0, QEMU 8.2 and tshark 4.6.9 from the PPA, on two fresh guests
([`evidence/codelab-run.txt`](https://github.com/ayaanabbasraza5/qnx-iec61850/blob/main/evidence/codelab-run.txt)).
Every step gave the output shown above. The `sudo` commands of step 1 were not run there (the
packages were already installed). Not tried: a host without KVM, and other Linux
distributions.
