#!/usr/bin/env bash
# Gate test: build hello with qcc, run it and uname -a in the QNX guest,
# and record the results under evidence/. Expects QEMU to be running.
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/env.sh
mkdir -p build evidence

{
    echo "# date: $(date -u +%FT%TZ)"
    echo "# qcc -V"; qcc -V 2>&1
    echo "# compile"
    set -x
    qcc -Vgcc_ntox86_64 -Wall -O2 -o build/hello gate/hello.c
    set +x
    file build/hello
} > evidence/hello-build.log 2>&1

{
    echo "# host: $(uname -a)"
    echo "# guest: uname -a"
    ssh "${SSH_OPTS[@]}" root@127.0.0.1 'uname -a'
} > evidence/guest-uname.txt 2>&1

{
    echo "# guest: /tmp/hello"
    scripts/copy-and-run.sh build/hello
} > evidence/hello-run.txt 2>&1

cat evidence/guest-uname.txt evidence/hello-run.txt
