/*
 * breaker.c - demo circuit breaker (guest B).
 *
 * - Subscribes to the relay's GOOSE trip message (goose_ids.h).
 *   A valid message with trip = true opens the breaker.
 * - The breaker stays open after the trip clears. An MMS client closes it with
 *   a direct control on XCBR1.Pos (ctlVal true = close, false = open). Close is
 *   refused while the last trip message still says trip = true.
 * - GOOSE supervision: a SCHED_FIFO thread wakes on a CLOCK_MONOTONIC timer
 *   pulse every 10 ms. If no valid message arrived within the timeAllowedToLive
 *   (TAL) of the last one, it raises an alarm; the next valid message clears it.
 *   The breaker also measures the gap between consecutive valid messages with
 *   CLOCK_MONOTONIC and keeps the largest one.
 * - MMS data model (default TCP port 102):
 *     QNXBreakerB/XCBR1.Pos.stVal         [ST]  Dbpos: on (closed) / off (open)
 *     QNXBreakerB/XCBR1.OpCnt.stVal       [ST]  number of trip openings
 *     QNXBreakerB/LGOS1.St.stVal          [ST]  true while GOOSE supervision is healthy
 *     QNXBreakerB/LGOS1.LastStNum.stVal   [ST]  stNum of the last valid message
 *     QNXBreakerB/LGOS1.AlmCnt.stVal      [ST]  number of lost-message alarms (not in IEC 61850-7-4)
 *     QNXBreakerB/LGOS1.LastGapms.stVal   [ST]  gap before the last restored message, ms (not in 7-4)
 *     QNXBreakerB/LGOS1.MaxGapms.stVal    [ST]  largest gap between valid messages, ms (not in 7-4)
 * - Events go to stdout and to the slog2 buffer set "breaker".
 *
 * Usage: breaker [-i iface] [-p tcp_port] [-P prio]
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "goose_receiver.h"
#include "goose_subscriber.h"
#include "hal_time.h"
#include "iec61850_server.h"
#include "iec61850_model.h"
#include "iec61850_dynamic_model.h"
#include "iec61850_cdc.h"
#include "mms_value.h"

#include "goose_ids.h"
#include "qnx_rt.h"

#define SUPERVISION_PERIOD_US 10000

static const char* ifName = "vtnet1";
static int tcpPort = 102;
static int fifoPrio = 40;
static volatile sig_atomic_t running = 1;

static IedServer server;
static DataAttribute *daPos, *daPosT, *daOpCnt, *daSt, *daLastStNum, *daAlmCnt, *daLastGap, *daMaxGap;

/* Shared between the GOOSE receiver thread, the supervision thread and the
 * MMS control handler. QNX mutexes use priority inheritance by default. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
    bool     seen;           /* at least one valid message */
    uint32_t stNum, sqNum;
    bool     trip;           /* trip value of the last valid message */
    uint64_t lastRxMs;       /* CLOCK_MONOTONIC */
    uint64_t deadlineMs;     /* lastRxMs + TAL */
    uint32_t tal;
    uint64_t lastT;          /* header time t of the last valid message (UTC ms) */
    bool     alarm;
    int32_t  almCnt;
    uint32_t maxGapMs;
    unsigned msgs, seqErrors, restarts;
    bool     closed;         /* breaker position */
    int32_t  opCnt;
} st = { .closed = true };

static DataAttribute*
attr(IedModel* model, const char* ref)
{
    DataAttribute* da = (DataAttribute*) IedModel_getModelNodeByObjectReference(model, ref);
    if (da == NULL) {
        fprintf(stderr, "model error: %s not found\n", ref);
        exit(2);
    }
    return da;
}

static IedModel*
buildModel(void)
{
    IedModel* model = IedModel_create("QNXBreaker");
    LogicalDevice* ld = LogicalDevice_create("B", model);

    LogicalNode* lln0 = LogicalNode_create("LLN0", ld);
    CDC_ENS_create("Beh", (ModelNode*) lln0, 0);

    LogicalNode* xcbr = LogicalNode_create("XCBR1", ld);
    CDC_ENS_create("Beh", (ModelNode*) xcbr, 0);
    CDC_DPC_create("Pos", (ModelNode*) xcbr, 0, CDC_CTL_MODEL_DIRECT_NORMAL);
    CDC_INS_create("OpCnt", (ModelNode*) xcbr, 0);

    LogicalNode* lgos = LogicalNode_create("LGOS1", ld);
    CDC_SPS_create("St", (ModelNode*) lgos, 0);
    CDC_INS_create("LastStNum", (ModelNode*) lgos, 0);
    CDC_INS_create("AlmCnt", (ModelNode*) lgos, 0);
    CDC_INS_create("LastGapms", (ModelNode*) lgos, 0);
    CDC_INS_create("MaxGapms", (ModelNode*) lgos, 0);
    return model;
}

/* Lock order: the MMS control handler may run with the data model locked and
 * then takes `lock`. So no code may take the data model lock while holding
 * `lock`: the GOOSE and supervision paths decide under `lock`, release it, and
 * only then update the data model. */

static void
updatePosition(bool closed, int32_t opCnt)
{
    IedServer_lockDataModel(server);
    IedServer_updateDbposValue(server, daPos, closed ? DBPOS_ON : DBPOS_OFF);
    IedServer_updateUTCTimeAttributeValue(server, daPosT, Hal_getTimeInMs());
    IedServer_updateInt32AttributeValue(server, daOpCnt, opCnt);
    IedServer_unlockDataModel(server);
}

static void
onGoose(GooseSubscriber sub, void* param)
{
    (void) param;
    uint64_t now = rt_now_ms();

    /* libiec61850 marks a message invalid when it has the same stNum as the last
     * one and a sqNum that is not higher (replay protection). A restarted
     * publisher starts again at stNum 1, sqNum 0, which can look like that.
     * Accept it as a restart only if the header time t (time of the last state
     * change, set when the publisher starts) is newer than in the last message:
     * a replayed old frame carries an old t. */
    bool valid = GooseSubscriber_isValid(sub);
    bool parsedOk = (GooseSubscriber_getParseError(sub) == GOOSE_PARSE_ERROR_NO_ERROR);
    uint64_t hdrT = GooseSubscriber_getTimestamp(sub);
    if (!valid && !(parsedOk && GooseSubscriber_getStNum(sub) == 1 && GooseSubscriber_getSqNum(sub) == 0)) {
        rt_log(SLOG2_WARNING, "breaker: invalid GOOSE message ignored (stNum=%u sqNum=%u parse error %d)",
               GooseSubscriber_getStNum(sub), GooseSubscriber_getSqNum(sub),
               (int) GooseSubscriber_getParseError(sub));
        return;
    }
    MmsValue* values = GooseSubscriber_getDataSetValues(sub);
    MmsValue* v0 = values ? MmsValue_getElement(values, 0) : NULL;
    if (v0 == NULL || MmsValue_getType(v0) != MMS_BOOLEAN) {
        rt_log(SLOG2_WARNING, "breaker: GOOSE data set does not start with a BOOLEAN, ignored");
        return;
    }
    bool trip = MmsValue_getBoolean(v0);
    MmsValue* v2 = MmsValue_getElement(values, 2);
    float current = (v2 && MmsValue_getType(v2) == MMS_FLOAT) ? MmsValue_toFloat(v2) : -1.0f;
    uint32_t stNum = GooseSubscriber_getStNum(sub);
    uint32_t sqNum = GooseSubscriber_getSqNum(sub);
    uint32_t tal = GooseSubscriber_getTimeAllowedToLive(sub);

    pthread_mutex_lock(&lock);
    bool restart = false;
    if (!valid) {
        if (!st.seen || hdrT <= st.lastT) {
            rt_log(SLOG2_WARNING, "breaker: GOOSE stNum=1 sqNum=0 with old time t ignored (replay?)");
            pthread_mutex_unlock(&lock);
            return;
        }
        restart = true;
    }
    uint32_t gap = st.seen ? (uint32_t) (now - st.lastRxMs) : 0;
    if (st.seen && gap > st.maxGapMs)
        st.maxGapMs = gap;

    if (!st.seen)
        rt_log(SLOG2_INFO, "breaker: first GOOSE message stNum=%u sqNum=%u trip=%s TAL=%u ms", stNum, sqNum,
               trip ? "true" : "false", tal);
    else if (restart || (stNum == 1 && sqNum == 0 && st.stNum != 0 && stNum != st.stNum + 1)) {
        st.restarts++;
        rt_log(SLOG2_NOTICE, "breaker: publisher restarted (stNum %u -> 1), gap %u ms", st.stNum, gap);
    }
    else if (stNum == st.stNum && sqNum == st.sqNum + 1)
        ; /* normal retransmission */
    else if (stNum == st.stNum + 1 && sqNum == 0)
        rt_log(SLOG2_NOTICE, "breaker: GOOSE state change stNum=%u trip=%s current=%.1f A", stNum,
               trip ? "true" : "false", current);
    else {
        st.seqErrors++;
        rt_log(SLOG2_WARNING, "breaker: GOOSE sequence error: stNum %u->%u sqNum %u->%u", st.stNum, stNum,
               st.sqNum, sqNum);
    }

    bool wasAlarm = st.alarm, first = !st.seen;
    if (st.alarm) {
        st.alarm = false;
        rt_log(SLOG2_NOTICE, "breaker: GOOSE supervision OK again after a gap of %u ms (alarm cleared)", gap);
    }
    bool newSt = (!st.seen || restart || stNum != st.stNum);
    st.seen = true;
    st.lastT = hdrT;
    st.stNum = stNum;
    st.sqNum = sqNum;
    st.trip = trip;
    st.tal = tal;
    st.lastRxMs = now;
    st.deadlineMs = now + tal;
    st.msgs++;
    uint32_t maxGap = st.maxGapMs;

    bool openNow = false;
    if (trip && st.closed) {
        st.closed = false;
        st.opCnt++;
        openNow = true;
        rt_log(SLOG2_WARNING, "breaker: OPEN (GOOSE trip stNum=%u, current %.1f A)", stNum, current);
    }
    int32_t opCnt = st.opCnt;
    pthread_mutex_unlock(&lock);

    IedServer_lockDataModel(server);
    if (wasAlarm || first)
        IedServer_updateBooleanAttributeValue(server, daSt, true);
    if (wasAlarm)
        IedServer_updateInt32AttributeValue(server, daLastGap, (int32_t) gap);
    if (newSt)
        IedServer_updateInt32AttributeValue(server, daLastStNum, (int32_t) stNum);
    IedServer_updateInt32AttributeValue(server, daMaxGap, (int32_t) maxGap);
    IedServer_unlockDataModel(server);
    if (openNow)
        updatePosition(false, opCnt);
}

static void*
supervisionThread(void* arg)
{
    (void) arg;
    rt_timer_t tmr;
    char desc[48];
    if (rt_timer_start(&tmr, SUPERVISION_PERIOD_US, fifoPrio) == -1) {
        rt_log(SLOG2_ERROR, "breaker: timer setup failed: %s", strerror(errno));
        running = 0;
        return NULL;
    }
    rt_log(SLOG2_INFO, "breaker: supervision thread %s, period %u us", rt_sched_desc(desc, sizeof(desc)),
           SUPERVISION_PERIOD_US);

    while (running) {
        if (rt_timer_wait(&tmr) == -1)
            break;
        uint64_t now = rt_now_ms();
        bool raise = false;
        int32_t almCnt = 0;
        pthread_mutex_lock(&lock);
        if (st.seen && !st.alarm && now > st.deadlineMs) {
            st.alarm = true;
            st.almCnt++;
            almCnt = st.almCnt;
            raise = true;
            rt_log(SLOG2_WARNING, "breaker: ALARM GOOSE lost: no valid message for %llu ms (TAL %u ms)",
                   (unsigned long long) (now - st.lastRxMs), st.tal);
        }
        pthread_mutex_unlock(&lock);
        if (raise) {
            IedServer_lockDataModel(server);
            IedServer_updateBooleanAttributeValue(server, daSt, false);
            IedServer_updateInt32AttributeValue(server, daAlmCnt, almCnt);
            IedServer_unlockDataModel(server);
        }
    }
    rt_timer_stop(&tmr);
    return NULL;
}

/* Runs before the client gets its answer: a refusal here reaches the client as
 * a negative response. (For direct control the operate handler below runs after
 * the response is sent, so it cannot refuse.) */
static CheckHandlerResult
onCheck(ControlAction action, void* param, MmsValue* ctlVal, bool test, bool interlockCheck)
{
    (void) action;
    (void) param;
    (void) interlockCheck;
    if (test || MmsValue_getType(ctlVal) != MMS_BOOLEAN)
        return CONTROL_VALUE_INVALID;
    pthread_mutex_lock(&lock);
    bool refuse = MmsValue_getBoolean(ctlVal) && st.trip;
    pthread_mutex_unlock(&lock);
    if (refuse) {
        rt_log(SLOG2_WARNING, "breaker: MMS close refused, trip still active");
        return CONTROL_TEMPORARILY_UNAVAILABLE;
    }
    return CONTROL_ACCEPTED;
}

static ControlHandlerResult
onControl(ControlAction action, void* param, MmsValue* ctlVal, bool test)
{
    (void) action;
    (void) param;
    if (test || MmsValue_getType(ctlVal) != MMS_BOOLEAN)
        return CONTROL_RESULT_FAILED;
    bool close = MmsValue_getBoolean(ctlVal);

    ControlHandlerResult rc = CONTROL_RESULT_OK;
    bool change = false;
    pthread_mutex_lock(&lock);
    if (close && st.trip) {
        rt_log(SLOG2_WARNING, "breaker: MMS close refused at operate, trip active");
        rc = CONTROL_RESULT_FAILED;
    }
    else if (close != st.closed) {
        st.closed = close;
        change = true;
        rt_log(SLOG2_NOTICE, "breaker: %s (MMS control)", close ? "CLOSED" : "OPEN");
    }
    pthread_mutex_unlock(&lock);
    if (change) {
        /* No data model lock here: the server may already hold it while it runs this handler. */
        IedServer_updateDbposValue(server, daPos, close ? DBPOS_ON : DBPOS_OFF);
        IedServer_updateUTCTimeAttributeValue(server, daPosT, Hal_getTimeInMs());
    }
    return rc;
}

int
main(int argc, char** argv)
{
    int c;
    while ((c = getopt(argc, argv, "i:p:P:")) != -1) {
        switch (c) {
        case 'i': ifName = optarg; break;
        case 'p': tcpPort = atoi(optarg); break;
        case 'P': fifoPrio = atoi(optarg); break;
        default:
            fprintf(stderr, "usage: %s [-i iface] [-p tcp_port] [-P prio]\n", argv[0]);
            return 1;
        }
    }

    setvbuf(stdout, NULL, _IOLBF, 0);
    /* Block SIGINT/SIGTERM before any thread exists, so every thread inherits
     * the mask and only the main thread receives them, in sigwait() below. */
    sigset_t stopSignals;
    sigemptyset(&stopSignals);
    sigaddset(&stopSignals, SIGINT);
    sigaddset(&stopSignals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &stopSignals, NULL);
    rt_log_init("breaker");
    rt_log(SLOG2_INFO, "breaker: starting pid %d uid %d, GOOSE on %s, MMS port %d", (int) getpid(),
           (int) getuid(), ifName, tcpPort);

    IedModel* model = buildModel();
    IedServerConfig cfg = IedServerConfig_create();
    server = IedServer_createWithConfig(model, NULL, cfg);
    IedServerConfig_destroy(cfg);

    daPos = attr(model, "QNXBreakerB/XCBR1.Pos.stVal");
    daPosT = attr(model, "QNXBreakerB/XCBR1.Pos.t");
    daOpCnt = attr(model, "QNXBreakerB/XCBR1.OpCnt.stVal");
    daSt = attr(model, "QNXBreakerB/LGOS1.St.stVal");
    daLastStNum = attr(model, "QNXBreakerB/LGOS1.LastStNum.stVal");
    daAlmCnt = attr(model, "QNXBreakerB/LGOS1.AlmCnt.stVal");
    daLastGap = attr(model, "QNXBreakerB/LGOS1.LastGapms.stVal");
    daMaxGap = attr(model, "QNXBreakerB/LGOS1.MaxGapms.stVal");

    IedServer_updateDbposValue(server, daPos, DBPOS_ON);
    IedServer_updateUTCTimeAttributeValue(server, daPosT, Hal_getTimeInMs());
    IedServer_updateBooleanAttributeValue(server, daSt, false);
    IedServer_updateInt32AttributeValue(server, attr(model, "QNXBreakerB/LLN0.Beh.stVal"), 1);
    IedServer_updateInt32AttributeValue(server, attr(model, "QNXBreakerB/XCBR1.Beh.stVal"), 1);
    DataObject* doPos = (DataObject*) IedModel_getModelNodeByObjectReference(model, "QNXBreakerB/XCBR1.Pos");
    IedServer_setPerformCheckHandler(server, doPos, onCheck, NULL);
    IedServer_setControlHandler(server, doPos, onControl, NULL);

    IedServer_start(server, tcpPort);
    if (!IedServer_isRunning(server)) {
        rt_log(SLOG2_ERROR, "breaker: cannot start MMS server on port %d", tcpPort);
        return 3;
    }
    rt_log(SLOG2_INFO, "breaker: MMS server listening on port %d, breaker CLOSED", tcpPort);

    GooseReceiver rx = GooseReceiver_create();
    GooseReceiver_setInterfaceId(rx, ifName);
    GooseSubscriber sub = GooseSubscriber_create(TRIP_GO_CB_REF, NULL);
    GooseSubscriber_setDstMac(sub, (uint8_t*) TRIP_DST_MAC);
    GooseSubscriber_setAppId(sub, TRIP_APP_ID);
    GooseSubscriber_setListener(sub, onGoose, NULL);
    GooseReceiver_addSubscriber(rx, sub);
    GooseReceiver_start(rx);
    if (!GooseReceiver_isRunning(rx)) {
        rt_log(SLOG2_ERROR, "breaker: cannot start GOOSE receiver on %s", ifName);
        IedServer_stop(server);
        return 2;
    }
    rt_log(SLOG2_INFO, "breaker: subscribed to %s appId 0x%04x on %s", TRIP_GO_CB_REF, TRIP_APP_ID, ifName);

    pthread_t th;
    int rc = rt_start_fifo_thread(&th, fifoPrio, supervisionThread, NULL);
    if (rc != 0) {
        rt_log(SLOG2_ERROR, "breaker: cannot start SCHED_FIFO thread at prio %d: %s", fifoPrio, strerror(rc));
        GooseReceiver_stop(rx);
        IedServer_stop(server);
        return 4;
    }

    int sig;
    sigwait(&stopSignals, &sig);
    running = 0;

    pthread_join(th, NULL);
    GooseReceiver_stop(rx);
    pthread_mutex_lock(&lock);
    rt_log(SLOG2_INFO,
           "breaker: SUMMARY messages=%u sequenceErrors=%u publisherRestarts=%u alarms=%d maxGap=%u ms "
           "position=%s opCnt=%d", st.msgs, st.seqErrors, st.restarts, (int) st.almCnt, st.maxGapMs,
           st.closed ? "closed" : "open", (int) st.opCnt);
    pthread_mutex_unlock(&lock);
    GooseReceiver_destroy(rx);
    IedServer_stop(server);
    IedServer_destroy(server);
    IedModel_destroy(model);
    return 0;
}
