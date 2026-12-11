/*
 * goose_demo_sub.c - GOOSE demo subscriber (guest B) for libiec61850 on QNX 8.0.
 *
 * Subscribes to the control block sent by goose_demo_pub and prints every
 * message: stNum, sqNum, the data set values, and whether the stNum/sqNum
 * sequence is as IEC 61850-8-1 expects:
 *   - same stNum   -> sqNum must be the previous sqNum + 1
 *   - stNum + 1    -> a state change; sqNum must restart at 0
 * Stops on SIGINT/SIGTERM or after <seconds>, then prints a SUMMARY line.
 *
 * Usage: goose_demo_sub <interface> [seconds (default: run until signal)]
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "goose_receiver.h"
#include "goose_subscriber.h"
#include "hal_thread.h"
#include "hal_time.h"
#include "mms_value.h"

#define GO_CB_REF "QNXRelayA/LLN0$GO$gcbTrip"
#define APP_ID    0x3001

static volatile sig_atomic_t running = 1;

static struct {
    bool     seen;
    uint32_t stNum, sqNum;
    unsigned msgs, changes, seqErrors, invalid;
} st;

static void
onSignal(int sig)
{
    (void) sig;
    running = 0;
}

static void
listener(GooseSubscriber sub, void* param)
{
    (void) param;
    uint32_t stNum = GooseSubscriber_getStNum(sub);
    uint32_t sqNum = GooseSubscriber_getSqNum(sub);
    bool valid = GooseSubscriber_isValid(sub);
    MmsValue* values = GooseSubscriber_getDataSetValues(sub);

    bool trip = false;
    int count = -1;
    if (values && (MmsValue_getType(values) == MMS_ARRAY || MmsValue_getType(values) == MMS_STRUCTURE)) {
        MmsValue* v0 = MmsValue_getElement(values, 0);
        MmsValue* v1 = MmsValue_getElement(values, 1);
        if (v0 && MmsValue_getType(v0) == MMS_BOOLEAN) trip = MmsValue_getBoolean(v0);
        if (v1 && MmsValue_getType(v1) == MMS_INTEGER) count = MmsValue_toInt32(v1);
    }

    const char* check = "first message";
    if (st.seen) {
        if (stNum == st.stNum && sqNum == st.sqNum + 1)
            check = "ok (sqNum +1)";
        else if (stNum == st.stNum + 1 && sqNum == 0) {
            check = "STATE CHANGE (stNum +1, sqNum reset to 0)";
            st.changes++;
        }
        else {
            check = "SEQUENCE ERROR";
            st.seqErrors++;
        }
    }
    if (!valid)
        st.invalid++;

    st.seen = true;
    st.stNum = stNum;
    st.sqNum = sqNum;
    st.msgs++;

    printf("rx stNum=%u sqNum=%u valid=%s trip=%s tripCount=%d TAL=%ums -> %s\n",
           stNum, sqNum, valid ? "yes" : "NO", trip ? "true" : "false", count,
           GooseSubscriber_getTimeAllowedToLive(sub), check);
}

int
main(int argc, char** argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <interface> [seconds]\n", argv[0]);
        return 1;
    }
    int seconds = (argc > 2) ? atoi(argv[2]) : 0;

    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGINT, onSignal);
    signal(SIGTERM, onSignal);

    GooseReceiver rx = GooseReceiver_create();
    GooseReceiver_setInterfaceId(rx, argv[1]);

    GooseSubscriber sub = GooseSubscriber_create(GO_CB_REF, NULL);
    uint8_t dst[6] = { 0x01, 0x0c, 0xcd, 0x01, 0x00, 0x30 };
    GooseSubscriber_setDstMac(sub, dst);
    GooseSubscriber_setAppId(sub, APP_ID);
    GooseSubscriber_setListener(sub, listener, NULL);
    GooseReceiver_addSubscriber(rx, sub);

    GooseReceiver_start(rx);
    if (!GooseReceiver_isRunning(rx)) {
        printf("ERROR: cannot start GOOSE receiver on %s (interface missing or no BPF access)\n", argv[1]);
        GooseReceiver_destroy(rx);
        return 2;
    }
    printf("Demonstration only. Not for use in a real substation or any safety-related system.\n");
    printf("subscriber: if=%s gocbRef=%s appId=0x%04x listening\n", argv[1], GO_CB_REF, APP_ID);

    uint64_t end = Hal_getTimeInMs() + (uint64_t) seconds * 1000;
    while (running && (seconds == 0 || Hal_getTimeInMs() < end))
        Thread_sleep(50);

    GooseReceiver_stop(rx);
    printf("SUMMARY messages=%u stateChanges=%u sequenceErrors=%u invalid=%u lastStNum=%u lastSqNum=%u\n",
           st.msgs, st.changes, st.seqErrors, st.invalid, st.stNum, st.sqNum);
    GooseReceiver_destroy(rx);
    return (st.msgs > 0 && st.seqErrors == 0 && st.invalid == 0) ? 0 : 3;
}
