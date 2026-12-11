/*
 * goose_demo_pub.c - GOOSE demo publisher (guest A) for libiec61850 on QNX 8.0.
 *
 * Publishes one GOOSE control block with a 3-value data set
 *   [0] BOOLEAN  trip       (the state that changes)
 *   [1] INT32    tripCount  (number of state changes so far)
 *   [2] UTCTIME  changeTime (time of the last state change)
 * using the IEC 61850-8-1 transmission pattern:
 *   - steady state: one message every heartbeat (sqNum += 1, stNum unchanged)
 *   - state change: stNum += 1, sqNum restarts at 0, message sent at once, then
 *     repeated quickly (10, 20, 40, ... ms) until the interval reaches the heartbeat.
 *
 * Usage: goose_demo_pub <interface> [changes (default 2)] [heartbeat_ms (default 1000)]
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "goose_publisher.h"
#include "hal_thread.h"
#include "hal_time.h"
#include "linked_list.h"
#include "mms_value.h"

#define GO_CB_REF    "QNXRelayA/LLN0$GO$gcbTrip"
#define DATA_SET_REF "QNXRelayA/LLN0$dsTrip"
#define GO_ID        "QNXRelayA_Trip"
#define APP_ID       0x3001
#define CONF_REV     1
#define STEADY_MSGS  3          /* heartbeats sent between state changes */

static uint64_t t0;
static uint32_t stNum = 1;      /* libiec61850 starts at stNum 1, sqNum 0 */
static uint32_t sqNum = 0;

static void
sendMsg(GoosePublisher pub, LinkedList dataSet, bool trip, const char* why)
{
    if (GoosePublisher_publish(pub, dataSet) == -1) {
        printf("ERROR: GoosePublisher_publish failed\n");
        exit(2);
    }
    printf("tx t=+%5llums stNum=%u sqNum=%u trip=%s  (%s)\n",
           (unsigned long long) (Hal_getTimeInMs() - t0), stNum, sqNum, trip ? "true" : "false", why);
    sqNum++;
}

int
main(int argc, char** argv)
{
    if (argc < 2) {
        fprintf(stderr, "usage: %s <interface> [changes] [heartbeat_ms]\n", argv[0]);
        return 1;
    }
    const char* ifName = argv[1];
    int changes = (argc > 2) ? atoi(argv[2]) : 2;
    int heartbeat = (argc > 3) ? atoi(argv[3]) : 1000;

    setvbuf(stdout, NULL, _IOLBF, 0);

    CommParameters cp = { 0 };
    cp.appId = APP_ID;
    cp.vlanId = 0;
    cp.vlanPriority = 4;
    uint8_t dst[6] = { 0x01, 0x0c, 0xcd, 0x01, 0x00, 0x30 };
    for (int i = 0; i < 6; i++)
        cp.dstAddress[i] = dst[i];

    GoosePublisher pub = GoosePublisher_create(&cp, ifName);
    if (pub == NULL) {
        printf("ERROR: cannot create GOOSE publisher on %s (interface missing or no BPF access)\n", ifName);
        return 2;
    }

    GoosePublisher_setGoCbRef(pub, GO_CB_REF);
    GoosePublisher_setDataSetRef(pub, DATA_SET_REF);
    GoosePublisher_setGoID(pub, GO_ID);
    GoosePublisher_setConfRev(pub, CONF_REV);
    GoosePublisher_setTimeAllowedToLive(pub, 2 * heartbeat);

    bool trip = false;
    MmsValue* vTrip = MmsValue_newBoolean(trip);
    MmsValue* vCount = MmsValue_newIntegerFromInt32(0);
    MmsValue* vTime = MmsValue_newUtcTimeByMsTime(Hal_getTimeInMs());

    LinkedList dataSet = LinkedList_create();
    LinkedList_add(dataSet, vTrip);
    LinkedList_add(dataSet, vCount);
    LinkedList_add(dataSet, vTime);

    t0 = Hal_getTimeInMs();
    printf("publisher: if=%s appId=0x%04x gocbRef=%s heartbeat=%dms TAL=%dms changes=%d\n",
           ifName, APP_ID, GO_CB_REF, heartbeat, 2 * heartbeat, changes);

    for (int c = 0; c <= changes; c++) {
        if (c > 0) {
            /* State change: new value, new stNum, sqNum back to 0, send now. */
            trip = !trip;
            MmsValue_setBoolean(vTrip, trip);
            MmsValue_setInt32(vCount, c);
            uint64_t now = GoosePublisher_increaseStNum(pub);
            MmsValue_setUtcTimeMs(vTime, now);
            stNum++;
            sqNum = 0;
            sendMsg(pub, dataSet, trip, "STATE CHANGE");

            /* Fast repeats with doubling interval until the heartbeat is reached. */
            for (int gap = 10; gap < heartbeat; gap *= 2) {
                Thread_sleep(gap);
                sendMsg(pub, dataSet, trip, "repeat");
            }
        }
        for (int i = 0; i < STEADY_MSGS; i++) {
            if ((c > 0) || (i > 0))
                Thread_sleep(heartbeat);
            sendMsg(pub, dataSet, trip, "heartbeat");
        }
    }

    printf("publisher: done, last stNum=%u sqNum=%u\n", stNum, sqNum - 1);

    GoosePublisher_destroy(pub);
    LinkedList_destroyDeep(dataSet, (LinkedListValueDeleteFunction) MmsValue_delete);
    return 0;
}
