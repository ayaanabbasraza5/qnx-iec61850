/*
 * breaker.c - demo circuit breaker (guest B).
 *
 * - Subscribes to the relay's GOOSE trip message (goose_ids.h).
 *   A valid message with trip = true opens the breaker.
 * - The breaker stays open after the trip clears. An MMS client closes it with
 *   a control on XCBR1.Pos (ctlVal true = close, false = open), control model
 *   select-before-operate with enhanced security: the client must select
 *   (SBOw) and then operate; an operate without a select is refused. Close is
 *   refused while the last trip message still says trip = true.
 * - With -a, MMS clients must send the ACSE password from that file
 *   (mms_auth.c); without TLS it crosses the network in clear text.
 * - GOOSE supervision: a SCHED_FIFO thread wakes on a CLOCK_MONOTONIC timer
 *   pulse every 10 ms. If no valid message arrived within the timeAllowedToLive
 *   (TAL) of the last one, it raises an alarm; the next valid message clears it.
 * - MMS data model (default TCP port 102):
 *     QNXBreakerB/XCBR1.Pos.stVal         [ST]  Dbpos: on (closed) / off (open)
 *     QNXBreakerB/XCBR1.OpCnt.stVal       [ST]  number of trip openings
 *     QNXBreakerB/LGOS1.St.stVal          [ST]  true while GOOSE supervision is healthy
 *     QNXBreakerB/LGOS1.NdsCom.stVal      [ST]  true while the subscription cannot be used: the last
 *                                               message had ndsCom set, or a confRev, data set
 *                                               reference or member mismatch
 *     QNXBreakerB/LGOS1.SimSt.stVal       [ST]  true if the last message had the simulation flag
 *     QNXBreakerB/LGOS1.ConfRevNum.stVal  [ST]  confRev of the last message received (configured: 1)
 *     QNXBreakerB/LGOS1.LastStNum.stVal   [ST]  stNum of the last valid message
 *                                               (project-specific name, not from IEC 61850-7-4)
 *     QNXBreakerB/LGOS1.AlmCnt.stVal      [ST]  number of lost-message alarms
 *                                               (project-specific name, not from IEC 61850-7-4)
 *   NdsCom, SimSt and ConfRevNum are LGOS names; the text of IEC 61850-7-4
 *   was not available, so they were not checked against it.
 * - GOOSE input checks (each refuses the message and logs it): confRev not 1,
 *   data set reference not QNXRelayA/LLN0$dsTrip, simulation flag set while
 *   the breaker is not in test mode (-T), ndsCom set (also raises the alarm
 *   at once), wrong number or type of data set members. Then the replay rules
 *   in onGoose().
 * - Threads: GOOSE is received in the breaker's own SCHED_FIFO thread (the library's
 *   threadless receiver mode, GooseReceiver_tick), at the same priority as the
 *   relay's protection thread, so the open decision runs at the trip priority.
 *   The library's own receiver thread is not used. The MMS server threads stay
 *   at the default priority. mlockall() is called (a no-op on QNX 8.0, where
 *   process memory is always locked).
 * - Guard restarts: the /dev/goose HAL reopens the device when the guard dies
 *   and comes back (hal_goosedev.c); the receive thread logs it.
 * - Events go to stdout and to the slog2 buffer set "breaker".
 *
 * Usage: breaker [-i iface] [-p tcp_port] [-P prio] [-T] [-a pwfile]
 *   -T  test mode: accept GOOSE messages with the simulation flag; LLN0.Beh = test
 *   -a  file with the MMS (ACSE) password; default none: no password check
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
#include "mms_auth.h"
#include "hal_goosedev.h"
#include "qnx_rt.h"

#define SUPERVISION_PERIOD_US 10000

static const char* ifName = "vtnet1";
static int tcpPort = 102;
static int fifoPrio = 40;
static bool testMode = false;
static const char* pwFile = NULL;
static volatile sig_atomic_t running = 1;

static IedServer server;
static DataAttribute *daPos, *daPosT, *daOpCnt, *daSt, *daLastStNum, *daAlmCnt;
static DataAttribute *daNdsCom, *daSimSt, *daConfRev;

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
    unsigned msgs, seqErrors, restarts, replays, refused;
    bool     ndsCom;         /* LGOS1.NdsCom */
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
    CDC_DPC_create("Pos", (ModelNode*) xcbr, 0, CDC_CTL_MODEL_SBO_ENHANCED);
    CDC_INS_create("OpCnt", (ModelNode*) xcbr, 0);

    LogicalNode* lgos = LogicalNode_create("LGOS1", ld);
    CDC_SPS_create("St", (ModelNode*) lgos, 0);
    CDC_SPS_create("NdsCom", (ModelNode*) lgos, 0);
    CDC_SPS_create("SimSt", (ModelNode*) lgos, 0);
    CDC_INS_create("ConfRevNum", (ModelNode*) lgos, 0);
    CDC_INS_create("LastStNum", (ModelNode*) lgos, 0);
    CDC_INS_create("AlmCnt", (ModelNode*) lgos, 0);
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

/* GOOSE input checks. Returns NULL if the message may be used, otherwise the
 * reason. *alarmNow is set for ndsCom (the publisher says it cannot be used). */
static const char*
checkInput(GooseSubscriber sub, MmsValue* values, bool* alarmNow)
{
    static const MmsType types[TRIP_DS_SIZE] = { MMS_BOOLEAN, MMS_INTEGER, MMS_FLOAT, MMS_UTC_TIME };
    static char why[160];
    *alarmNow = false;
    if (GooseSubscriber_getParseError(sub) != GOOSE_PARSE_ERROR_NO_ERROR) {
        snprintf(why, sizeof(why), "data set members do not match the expected ones (library parse error %d)",
                 (int) GooseSubscriber_getParseError(sub));
        return why;
    }
    if (GooseSubscriber_needsCommission(sub)) {
        *alarmNow = true;
        return "ndsCom is set (publisher needs commissioning)";
    }
    if (GooseSubscriber_getConfRev(sub) != TRIP_CONF_REV) {
        snprintf(why, sizeof(why), "confRev %u, expected %u", GooseSubscriber_getConfRev(sub), (unsigned) TRIP_CONF_REV);
        return why;
    }
    const char* ds = GooseSubscriber_getDataSet(sub);
    if (ds == NULL || strcmp(ds, TRIP_DATA_SET_REF) != 0) {
        snprintf(why, sizeof(why), "data set reference %.60s, expected %s", ds ? ds : "(none)", TRIP_DATA_SET_REF);
        return why;
    }
    if (GooseSubscriber_isTest(sub) && !testMode)
        return "simulation flag set and the breaker is not in test mode";
    if (values == NULL || MmsValue_getType(values) != MMS_ARRAY ||
        MmsValue_getArraySize(values) != TRIP_DS_SIZE) {
        snprintf(why, sizeof(why), "data set has %d members, expected %d",
                 values && MmsValue_getType(values) == MMS_ARRAY ? (int) MmsValue_getArraySize(values) : -1,
                 TRIP_DS_SIZE);
        return why;
    }
    for (int i = 0; i < TRIP_DS_SIZE; i++) {
        MmsValue* v = MmsValue_getElement(values, i);
        if (v == NULL || MmsValue_getType(v) != types[i]) {
            snprintf(why, sizeof(why), "data set member %d has the wrong type", i);
            return why;
        }
    }
    return NULL;
}

/* Publish the input-check results in LGOS1 (outside `lock`, see lock order). */
static void
updateInputStatus(bool ndsCom, bool sim, uint32_t confRev, bool raiseAlarm, int32_t almCnt)
{
    IedServer_lockDataModel(server);
    IedServer_updateBooleanAttributeValue(server, daNdsCom, ndsCom);
    IedServer_updateBooleanAttributeValue(server, daSimSt, sim);
    IedServer_updateInt32AttributeValue(server, daConfRev, (int32_t) confRev);
    if (raiseAlarm) {
        IedServer_updateBooleanAttributeValue(server, daSt, false);
        IedServer_updateInt32AttributeValue(server, daAlmCnt, almCnt);
    }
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
    if (parsedOk && !valid && !(GooseSubscriber_getStNum(sub) == 1 && GooseSubscriber_getSqNum(sub) == 0)) {
        rt_log(SLOG2_WARNING, "breaker: GOOSE message ignored: same stNum, sqNum not higher (stNum=%u sqNum=%u)",
               GooseSubscriber_getStNum(sub), GooseSubscriber_getSqNum(sub));
        return;
    }
    MmsValue* values = GooseSubscriber_getDataSetValues(sub);
    bool alarmNow;
    const char* refuse = checkInput(sub, values, &alarmNow);
    bool sim = GooseSubscriber_isTest(sub);
    uint32_t confRev = GooseSubscriber_getConfRev(sub);
    if (refuse != NULL) {
        pthread_mutex_lock(&lock);
        st.refused++;
        unsigned n = st.refused;
        st.ndsCom = true;
        bool raise = alarmNow && st.seen && !st.alarm;
        if (raise) {
            st.alarm = true;
            st.almCnt++;
        }
        int32_t almCnt = st.almCnt;
        pthread_mutex_unlock(&lock);
        updateInputStatus(true, sim, confRev, raise, almCnt);
        if (n <= 10 || n % 100 == 0)
            rt_log(SLOG2_WARNING, "breaker: GOOSE message refused: %s (stNum %u sqNum %u, %u refused so far)%s", refuse,
                   GooseSubscriber_getStNum(sub), GooseSubscriber_getSqNum(sub), n,
                   raise ? "; ALARM raised" : "");
        return;
    }
    bool trip = MmsValue_getBoolean(MmsValue_getElement(values, 0));
    MmsValue* v2 = MmsValue_getElement(values, 2);
    float current = (v2 && MmsValue_getType(v2) == MMS_FLOAT) ? MmsValue_toFloat(v2) : -1.0f;
    uint32_t stNum = GooseSubscriber_getStNum(sub);
    uint32_t sqNum = GooseSubscriber_getSqNum(sub);
    uint32_t tal = GooseSubscriber_getTimeAllowedToLive(sub);

    /* Replay rules (follow the idea of IEC 62351-6; there is no message
     * authentication here). The library checks sqNum only while stNum stays
     * the same (upstream issue #606), so a captured frame with a lower stNum
     * passes it. Accept a frame only if it moves forward: a higher stNum, or
     * the same stNum with a higher sqNum, and a header time t that is not
     * older than the last one. The one exception is a publisher restart:
     * stNum 1, sqNum 0 and a newer t. A forged frame with higher counters and
     * a current t is still accepted: only authentication stops that. */
    pthread_mutex_lock(&lock);
    bool restart = false;
    if (st.seen) {
        restart = (stNum == 1 && sqNum == 0 && hdrT > st.lastT);
        bool older = stNum < st.stNum || (stNum == st.stNum && sqNum <= st.sqNum) || hdrT < st.lastT;
        if (older && !restart) {
            st.replays++;
            unsigned n = st.replays;
            uint32_t lastSt = st.stNum, lastSq = st.sqNum;
            pthread_mutex_unlock(&lock);
            if (n <= 10 || n % 100 == 0)
                rt_log(SLOG2_WARNING,
                       "breaker: GOOSE replay or old frame rejected: stNum %u sqNum %u trip=%s, last accepted "
                       "stNum %u sqNum %u (%u rejected so far)",
                       stNum, sqNum, trip ? "true" : "false", lastSt, lastSq, n);
            return;
        }
    }
    if (!valid && !restart) {
        pthread_mutex_unlock(&lock);
        rt_log(SLOG2_WARNING, "breaker: GOOSE stNum=1 sqNum=0 not accepted (no newer time t)");
        return;
    }

    if (!st.seen)
        rt_log(SLOG2_INFO, "breaker: first GOOSE message stNum=%u sqNum=%u trip=%s TAL=%u ms", stNum, sqNum,
               trip ? "true" : "false", tal);
    else if (restart || (stNum == 1 && sqNum == 0 && st.stNum != 0 && stNum != st.stNum + 1)) {
        st.restarts++;
        rt_log(SLOG2_NOTICE, "breaker: publisher restarted (stNum %u -> 1)", st.stNum);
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

    bool wasAlarm = st.alarm, first = !st.seen, wasNdsCom = st.ndsCom;
    st.ndsCom = false;
    if (st.alarm) {
        st.alarm = false;
        rt_log(SLOG2_NOTICE, "breaker: GOOSE supervision OK again (alarm cleared)");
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

    bool openNow = false;
    if (trip && st.closed) {
        st.closed = false;
        st.opCnt++;
        openNow = true;
    }
    int32_t opCnt = st.opCnt;
    pthread_mutex_unlock(&lock);

    /* Trip path: open first (here: the position in the data model; a real
     * breaker would drive its trip coil output at this point), log after. */
    if (openNow) {
        updatePosition(false, opCnt);
        rt_log(SLOG2_WARNING, "breaker: OPEN (GOOSE trip stNum=%u, current %.1f A)", stNum, current);
    }

    if (wasNdsCom || first || sim)
        updateInputStatus(false, sim, confRev, false, 0);
    IedServer_lockDataModel(server);
    if (wasAlarm || first)
        IedServer_updateBooleanAttributeValue(server, daSt, true);
    if (newSt)
        IedServer_updateInt32AttributeValue(server, daLastStNum, (int32_t) stNum);
    IedServer_unlockDataModel(server);
}

/* GOOSE receive thread (SCHED_FIFO): waits on /dev/goose, then lets the
 * library parse every queued frame; onGoose() runs in this thread. */
static GooseReceiver rx;

static void*
gooseRxThread(void* arg)
{
    EthernetSocket sock = (EthernetSocket) arg;
    char desc[48];
    rt_name_thread("goose-rx");
    rt_log(SLOG2_INFO, "breaker: GOOSE receive thread %s (threadless receiver)", rt_sched_desc(desc, sizeof(desc)));
    unsigned reopens = goosedev_reopen_count();
    while (running) {
        if (goosedev_wait_readable(sock, 100) > 0) {
            while (GooseReceiver_tick(rx))
                ;
        }
        unsigned n = goosedev_reopen_count();
        if (n != reopens) {
            reopens = n;
            rt_log(SLOG2_NOTICE, "breaker: reopened %s (goose_guard restarted)", ifName);
        }
    }
    return NULL;
}

static void*
supervisionThread(void* arg)
{
    (void) arg;
    rt_timer_t tmr;
    char desc[48];
    rt_name_thread("supervision");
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
            rt_log(SLOG2_WARNING, "breaker: ALARM GOOSE lost: no valid message within TAL (%u ms)", st.tal);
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

/* Runs at select and at operate, before the client gets its answer: a refusal
 * here reaches the client as a negative response. */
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
    while ((c = getopt(argc, argv, "i:p:P:Ta:")) != -1) {
        switch (c) {
        case 'i': ifName = optarg; break;
        case 'p': tcpPort = atoi(optarg); break;
        case 'P': fifoPrio = atoi(optarg); break;
        case 'T': testMode = true; break;
        case 'a': pwFile = optarg; break;
        default:
            fprintf(stderr, "usage: %s [-i iface] [-p tcp_port] [-P prio] [-T] [-a pwfile]\n", argv[0]);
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
    rt_lock_memory();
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
    daNdsCom = attr(model, "QNXBreakerB/LGOS1.NdsCom.stVal");
    daSimSt = attr(model, "QNXBreakerB/LGOS1.SimSt.stVal");
    daConfRev = attr(model, "QNXBreakerB/LGOS1.ConfRevNum.stVal");

    IedServer_updateDbposValue(server, daPos, DBPOS_ON);
    IedServer_updateUTCTimeAttributeValue(server, daPosT, Hal_getTimeInMs());
    IedServer_updateBooleanAttributeValue(server, daSt, false);
    /* Beh: 1 = on, 3 = test (IEC 61850-7-4 behaviour enumeration) */
    IedServer_updateInt32AttributeValue(server, attr(model, "QNXBreakerB/LLN0.Beh.stVal"), testMode ? 3 : 1);
    IedServer_updateInt32AttributeValue(server, attr(model, "QNXBreakerB/XCBR1.Beh.stVal"), 1);
    DataObject* doPos = (DataObject*) IedModel_getModelNodeByObjectReference(model, "QNXBreakerB/XCBR1.Pos");
    IedServer_setPerformCheckHandler(server, doPos, onCheck, NULL);
    IedServer_setControlHandler(server, doPos, onControl, NULL);
    if (pwFile != NULL && mms_auth_install(server, pwFile, "breaker") != 0)
        return 3;

    IedServer_start(server, tcpPort);
    if (!IedServer_isRunning(server)) {
        rt_log(SLOG2_ERROR, "breaker: cannot start MMS server on port %d", tcpPort);
        return 3;
    }
    rt_log(SLOG2_INFO, "breaker: MMS server listening on port %d, breaker CLOSED, XCBR1.Pos select-before-operate "
           "(enhanced security)%s", tcpPort, pwFile ? "" : ", no MMS password (-a not given)");

    rx = GooseReceiver_create();
    GooseReceiver_setInterfaceId(rx, ifName);
    GooseSubscriber sub = GooseSubscriber_create(TRIP_GO_CB_REF, NULL);
    GooseSubscriber_setDstMac(sub, (uint8_t*) TRIP_DST_MAC);
    GooseSubscriber_setAppId(sub, TRIP_APP_ID);
    GooseSubscriber_setListener(sub, onGoose, NULL);
    GooseReceiver_addSubscriber(rx, sub);
    EthernetSocket sock = GooseReceiver_startThreadless(rx);
    if (sock == NULL) {
        rt_log(SLOG2_ERROR, "breaker: cannot open GOOSE input %s", ifName);
        IedServer_stop(server);
        return 2;
    }
    rt_log(SLOG2_INFO, "breaker: subscribed to %s appId 0x%04x on %s", TRIP_GO_CB_REF, TRIP_APP_ID, ifName);

    pthread_t th, rxTh;
    int rc = rt_start_fifo_thread(&th, fifoPrio, supervisionThread, NULL);
    if (rc == 0) {
        rc = rt_start_fifo_thread(&rxTh, fifoPrio, gooseRxThread, sock);
        if (rc != 0) {
            running = 0;
            pthread_join(th, NULL);
        }
    }
    if (rc != 0) {
        rt_log(SLOG2_ERROR, "breaker: cannot start SCHED_FIFO thread at prio %d: %s", fifoPrio, strerror(rc));
        GooseReceiver_stopThreadless(rx);
        IedServer_stop(server);
        return 4;
    }

    int sig;
    sigwait(&stopSignals, &sig);
    running = 0;

    pthread_join(th, NULL);
    pthread_join(rxTh, NULL);
    GooseReceiver_stopThreadless(rx);
    pthread_mutex_lock(&lock);
    rt_log(SLOG2_INFO,
           "breaker: SUMMARY messages=%u sequenceErrors=%u publisherRestarts=%u replaysRejected=%u inputRefused=%u "
           "alarms=%d position=%s opCnt=%d", st.msgs, st.seqErrors, st.restarts, st.replays, st.refused,
           (int) st.almCnt,
           st.closed ? "closed" : "open", (int) st.opCnt);
    pthread_mutex_unlock(&lock);
    GooseReceiver_destroy(rx);
    IedServer_stop(server);
    IedServer_destroy(server);
    IedModel_destroy(model);
    return 0;
}
