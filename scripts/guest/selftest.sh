#!/bin/sh
# Self-test for the libiec61850 examples. Runs ON the QNX guest (and on Linux
# as a reference). Starts each upstream server example and runs the matching
# upstream client example against it over loopback. No special hardware needed.
# Usage: [PORT=102] sh selftest.sh [bindir]     (cfg/ must sit next to bindir)
BIN=${1:-/data/iec61850/bin}
CFG=$(dirname "$BIN")/cfg
H=127.0.0.1
PORT=${PORT:-102}
PASS=0; FAIL=0; FAILED=""

pass() { echo "RESULT $1: PASS $2"; PASS=$((PASS+1)); }
fail() { echo "RESULT $1: FAIL $2"; FAIL=$((FAIL+1)); FAILED="$FAILED $1"; }

# run_t <seconds> <cmd...>: time limit; SIGINT first (clean exit), then SIGKILL.
run_t() {
    t=$1; shift
    "$@" & cp=$!
    ( sleep "$t"; kill -INT "$cp" 2>/dev/null; sleep 3; kill -KILL "$cp" 2>/dev/null ) & wp=$!
    wait "$cp"; rc=$?
    kill "$wp" 2>/dev/null; wait "$wp" 2>/dev/null
    return "$rc"
}

start_server() {
    SNAME=$1
    echo "### server: $SNAME (port $PORT)"
    ( cd "$CFG" && exec "$BIN/$SNAME" "$PORT" ) > "/tmp/srv-$SNAME.out" 2>&1 &
    SRV=$!
    sleep 1
}

# Fails the test if the server is no longer running (crash) before the script stops it.
stop_server() {
    if kill -0 "$SRV" 2>/dev/null; then
        kill -INT "$SRV" 2>/dev/null; sleep 1; kill -KILL "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null
        pass "server.$SNAME" "(still running after its clients)"
    else
        wait "$SRV"; rc=$?
        fail "server.$SNAME" "(exited early, status $rc)"
    fi
    echo "--- server log (tail):"; tail -4 "/tmp/srv-$SNAME.out"; echo
}

# check <name> <regex> <timeout> <cmd...>
#   regex must match the client output; a regex starting with '!' must NOT match.
check() {
    name=$1; re=$2; t=$3; shift 3
    echo "### client: $name"
    run_t "$t" "$@" > /tmp/cli.out 2>&1; rc=$?
    head -25 /tmp/cli.out
    case "$re" in
        !*) if [ "$rc" -eq 0 ] && ! grep -Eq "${re#!}" /tmp/cli.out; then ok=1; else ok=0; fi ;;
        *)  if grep -Eq "$re" /tmp/cli.out; then ok=1; else ok=0; fi ;;
    esac
    if [ $ok = 1 ]; then pass "$name" "(exit $rc)"; else fail "$name" "(exit $rc, expected /$re/)"; fi
    echo
}

echo "# libiec61850 example self-test on: $(uname -a)"
echo "# $(date)"
echo

start_server server_example_basic_io
check mms_utility.identity 'vendor:.*MZ' 10 "$BIN/mms_utility" -h $H -p $PORT -i -d
check mms_utility.read 'Read SUCCESS' 10 "$BIN/mms_utility" -h $H -p $PORT -a simpleIOGenericIO -r 'GGIO1$MX$AnIn1$mag$f'
# example1 reads, writes, reads a data set, enables reporting, then waits 60 s by design
check client_example1 'RptEna = ' 75 "$BIN/iec61850_client_example1" $H $PORT
check client_example4 'GGIO1\.AnIn0\.mag\.f: ' 15 "$BIN/iec61850_client_example4" $H $PORT
# reporting client runs until SIGINT; it must have received a report by then
check client_example_reporting 'received report for' 10 "$BIN/iec61850_client_example_reporting" $H $PORT
check client_example_async 'control: ID: .* success: 1' 20 "$BIN/iec61850_client_async" $H $PORT
stop_server

start_server server_example_control
check client_example_control 'operated successfully' 20 "$BIN/client_example_control" $H $PORT
stop_server

start_server server_example_ca
# prints nothing on success, "Failed to read array..." on error
check client_example_array '!Failed' 15 "$BIN/iec61850_client_example_array" $H $PORT
stop_server

start_server server_example_files
check file_tool.dir 'test' 15 "$BIN/file-tool" -h $H -p $PORT dir
stop_server

for s in server_example_simple server_example_dynamic server_example_sg \
         server_example_threadless server_example_write_handler server_example_deadband; do
    start_server "$s"
    check "$s.domains" 'Domains present' 10 "$BIN/mms_utility" -h $H -p $PORT -d
    stop_server
done

echo "# SUMMARY: $PASS passed, $FAIL failed.${FAILED:+ Failed:$FAILED}"
[ "$FAIL" -eq 0 ]
