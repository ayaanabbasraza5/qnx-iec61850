# libiec61850 [![Build](https://github.com/qnx-ports/build-files/actions/workflows/libiec61850.yml/badge.svg)](https://github.com/qnx-ports/build-files/actions/workflows/libiec61850.yml)

**NOTE**: QNX ports are only supported from a Linux host operating system

libiec61850 is an open-source (GPL-3.0) implementation of IEC 61850 MMS and GOOSE in C, from
MZ Automation: https://github.com/mz-automation/libiec61850. This port builds release
v1.6.2.1 for QNX 8.0 (x86_64 and aarch64le) with the upstream CMake files and the patches in
`patches/`, which `make` applies to the source once.

| Patch | What |
|---|---|
| 0001 | CMake: QNX selects the BSD HAL (sockets, BPF Ethernet, pthreads); link `socket` and `m` |
| 0002 | `POLL_IN` used where `POLLIN` is meant (BSD socket HAL) |
| 0003 | file provider: QNX `struct dirent` has no `d_type` |
| 0004 | two examples pass `NULL` to `printf("%s")`, which crashes on QNX |
| 0005 | BSD Ethernet HAL: open the cloning `/dev/bpf` first; fix `O_NONBLOCK` setting |
| 0006 | BSD Ethernet HAL: BPF filter accepts 802.1Q-tagged frames (GOOSE is usually tagged) |
| 0007 | GOOSE receiver: VLAN priority and VLAN ID decoded with the wrong masks |
| 0008 | GOOSE receiver: one-byte over-read on a frame with an empty APDU |

Not built: TLS, R-GOOSE, R-SMV and the SNTP client (they need mbedTLS).

Use `$(nproc)` instead of `4` after `JLEVEL=` and `-j` if you want to use the maximum number of
cores to build this project.

# Compile the port for QNX in a Docker container

**Pre-requisite**: Install Docker on Ubuntu https://docs.docker.com/engine/install/ubuntu/
```bash
# Create a workspace
mkdir -p ~/qnx_workspace && cd ~/qnx_workspace
git clone https://github.com/qnx-ports/build-files.git

# Build the Docker image and create a container
cd build-files/docker
./docker-build-qnx-image.sh
./docker-create-container.sh

# Now you are in the Docker container

# Source your SDP
source ~/qnx800/qnxsdp-env.sh

# Clone libiec61850 at the release this port is made for
cd ~/qnx_workspace
git clone -b v1.6.2.1 --depth 1 https://github.com/mz-automation/libiec61850.git

# Build libiec61850 (applies patches/ to the clone first)
QNX_PROJECT_ROOT="$(pwd)/libiec61850" make -C build-files/ports/libiec61850 install JLEVEL=4
```

# Compile the port for QNX on Ubuntu host
```bash
# Clone the repos
mkdir -p ~/qnx_workspace && cd ~/qnx_workspace
git clone https://github.com/qnx-ports/build-files.git
git clone -b v1.6.2.1 --depth 1 https://github.com/mz-automation/libiec61850.git

# Source your SDP
source ~/qnx800/qnxsdp-env.sh

# Build libiec61850
QNX_PROJECT_ROOT="$(pwd)/libiec61850" make -C build-files/ports/libiec61850 install JLEVEL=4
```

# How to run tests

The release archive has no unit tests, so the upstream examples are the tests: each server
example is started and the matching client example runs against it over loopback. The
examples are built in the build folder.

```bash
TARGET_HOST=<target-ip-address-or-hostname>
B=build-files/ports/libiec61850/nto-x86_64-o/build     # or nto-aarch64-le

# Library and examples to the target
scp $QNX_TARGET/x86_64/usr/local/lib/libiec61850.so* qnxuser@$TARGET_HOST:/data/home/qnxuser/lib
ssh qnxuser@$TARGET_HOST mkdir -p /data/home/qnxuser/iec61850
scp $B/examples/server_example_basic_io/server_example_basic_io \
    $B/examples/iec61850_client_example1/iec61850_client_example1 \
    qnxuser@$TARGET_HOST:/data/home/qnxuser/iec61850/
```

Run on the target (port 8102, so no privileged port is needed):

```bash
ssh qnxuser@$TARGET_HOST
export LD_LIBRARY_PATH=/data/home/qnxuser/lib
cd /data/home/qnxuser/iec61850
./server_example_basic_io 8102 &
./iec61850_client_example1 127.0.0.1 8102
kill %1
```

The client connects, reads values from the server's data model and prints them. A fuller
self-test (25 server/client checks) and two-guest GOOSE tests on QNX 8.0 in QEMU are in
https://github.com/ayaanabbasraza5/qnx-iec61850 (`scripts/guest/selftest.sh`).

**Note**: GOOSE needs raw Ethernet through `/dev/bpf` (io-sock), which normally needs root or a
security policy that allows it.
