/*
 * relay.c - demo overcurrent protection relay (guest A).
 *
 * - Serves an IEC 61850 data model over MMS (default TCP port 102):
 *     QNXRelayA/GGIO1.SimA.setMag.f     [SP]  test input: phase current in A,
 *                                             written by the host to inject a fault
 *     QNXRelayA/PTOC1.StrVal.setMag.f   [SP]  pickup threshold in A (default 500)
 *     QNXRelayA/PTOC1.OpDlTmms.setMag.i [SP]  definite-time pickup delay in ms
 *                                             (configured, default 20)
 *     QNXRelayA/PTOC1.Str.general       [ST]  start (current above threshold)
 *     QNXRelayA/PTOC1.Op.general        [ST]  operate (trip)
 *     QNXRelayA/PTOC1.OpCnt.stVal       [ST]  number of trips since start
 *     QNXRelayA/LLN0.Mod                [CO]  mode control (direct control): 1 = on, 3 = test
 *     QNXRelayA/LLN0.Mod.stVal, LLN0.Beh.stVal, PTOC1.Beh.stVal [ST]  current mode
 * - Access control: GGIO1.SimA is a virtual secondary-injection test input,
 *   written only in test mode. The settings StrVal and OpDlTmms are also
 *   read-only outside test mode. Every refused write is logged. With -a, MMS
 *   clients must send the ACSE password from that file (mms_auth.c); without
 *   TLS it crosses the network in clear text. Test mode does not otherwise
 *   follow IEC 61850-7-4 behaviour rules: the GOOSE data set has no quality,
 *   so no test flag goes out with the trip.
 * - The protection logic runs in a SCHED_FIFO thread. A CLOCK_MONOTONIC timer
 *   sends it a QNX pulse every period; the thread waits in MsgReceivePulse().
 *   Each tick it compares the current with the threshold. When the current
 *   stays above the threshold for the operate delay, the relay trips; when the
 *   current falls back to or below the threshold, the trip clears.
 * - Every trip and clear is a GOOSE state change (stNum + 1, sqNum = 0), sent
 *   at once, before any logging, and repeated with the interval doubling from
 *   10 ms (10, 20, 40, ... ms) until it reaches the heartbeat interval; after
 *   that a heartbeat goes out every heartbeat interval (configured values).
 *   The repeats follow the idea of IEC 61850-8-1 fast retransmission; the
 *   standard leaves the exact series to the implementation.
 * - Memory: mlockall() is called at start-up. QNX 8.0 already keeps all
 *   process memory locked, so the call documents intent and changes nothing.
 * - Events go to stdout and to the slog2 buffer set "relay" (slog2info -b relay).
 *
 * Usage: relay [-i iface] [-p tcp_port] [-H heartbeat_ms] [-t period_us] [-P prio] [-T] [-a pwfile]
 *   -i  interface (or GOOSE device) for GOOSE   default vtnet1
 *   -p  MMS TCP port                            default 102
 *   -H  GOOSE heartbeat in ms (TAL = 2 x this)  default 1000
 *   -t  protection period in microseconds       default 5000
 *   -P  SCHED_FIFO priority of the protection thread  default 40
 *   -T  start in test mode (LLN0.Mod = 3)       default on (1)
 *   -a  file with the MMS (ACSE) password       default none: no password check
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <errno.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "goose_publisher.h"
#include "hal_time.h"
#include "iec61850_server.h"
#include "iec61850_model.h"
#include "iec61850_dynamic_model.h"
#include "iec61850_cdc.h"
#include "linked_list.h"
#include "mms_value.h"

#include "goose_ids.h"
#include "hal_goosedev.h"
#include "mms_auth.h"
#include "qnx_rt.h"

#define FAST_REPEAT_MS 10   /* first repeat after a state change */

static const char* ifName = "vtnet1";
static int tcpPort = 102;
static uint32_t heartbeatMs = 1000;
static uint32_t periodUs = 5000;
static int fifoPrio = 40;
static const char* pwFile = NULL;

#define MODE_ON   1         /* IEC 61850-7-4 Mod/Beh values */
#define MODE_TEST 3
static atomic_int mode = MODE_ON;
static DataAttribute *daModSt, *daBeh, *daPtocBeh, *daSimA;
static atomic_uint writesRefused;

static volatile sig_atomic_t running = 1;

/* Inputs written by MMS clients (server thread), read by the protection thread. */
static _Atomic float simCurrent = 0.0f;
static _Atomic float threshold = 500.0f;
static _Atomic int32_t opDelayMs = 20;

static IedServer server;
static DataAttribute* daStr;
static DataAttribute* daStrT;
static DataAttribute* daOp;
static DataAttribute* daOpT;
static DataAttribute* daOpCnt;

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
    IedModel* model = IedModel_create("QNXRelay");
    LogicalDevice* ld = LogicalDevice_create("A", model);

    LogicalNode* lln0 = LogicalNode_create("LLN0", ld);
    CDC_ENC_create("Mod", (ModelNode*) lln0, 0, CDC_CTL_MODEL_DIRECT_NORMAL);
    CDC_ENS_create("Beh", (ModelNode*) lln0, 0);
    CDC_ENS_create("Health", (ModelNode*) lln0, 0);

    LogicalNode* ggio = LogicalNode_create("GGIO1", ld);
    CDC_ASG_create("SimA", (ModelNode*) ggio, 0, false);

    LogicalNode* ptoc = LogicalNode_create("PTOC1", ld);
    CDC_ENS_create("Beh", (ModelNode*) ptoc, 0);
    CDC_ACD_create("Str", (ModelNode*) ptoc, 0);
    CDC_ACT_create("Op", (ModelNode*) ptoc, 0);
    CDC_INS_create("OpCnt", (ModelNode*) ptoc, 0);
    CDC_ASG_create("StrVal", (ModelNode*) ptoc, 0, false);
    CDC_ASG_create("OpDlTmms", (ModelNode*) ptoc, 0, true);
    return model;
}

static MmsDataAccessError
onWrite(DataAttribute* da, MmsValue* value, ClientConnection conn, void* param)
{
    (void) da;
    (void) conn;
    const char* what = (const char*) param;

    if (atomic_load(&mode) != MODE_TEST) {
        atomic_fetch_add(&writesRefused, 1);
        rt_log(SLOG2_WARNING, "relay: MMS write of %s refused: %s (LLN0.Mod is not test)", what,
               strcmp(what, "SimA") == 0 ? "the test input is accepted only in test mode"
                                         : "settings are read-only outside test mode");
        return DATA_ACCESS_ERROR_OBJECT_ACCESS_DENIED;
    }

    if (strcmp(what, "SimA") == 0) {
        float v = MmsValue_toFloat(value);
        if (v < 0.0f || v > 1.0e6f)
            return DATA_ACCESS_ERROR_OBJECT_VALUE_INVALID;
        atomic_store(&simCurrent, v);
        rt_log(SLOG2_NOTICE, "relay: MMS write GGIO1.SimA = %.1f A (threshold %.1f A)", v,
               atomic_load(&threshold));
    }
    else if (strcmp(what, "StrVal") == 0) {
        float v = MmsValue_toFloat(value);
        if (v <= 0.0f || v > 1.0e6f)
            return DATA_ACCESS_ERROR_OBJECT_VALUE_INVALID;
        atomic_store(&threshold, v);
        rt_log(SLOG2_NOTICE, "relay: MMS write PTOC1.StrVal = %.1f A", v);
    }
    else if (strcmp(what, "OpDlTmms") == 0) {
        int32_t v = MmsValue_toInt32(value);
        if (v < 0 || v > 60000)
            return DATA_ACCESS_ERROR_OBJECT_VALUE_INVALID;
        atomic_store(&opDelayMs, v);
        rt_log(SLOG2_NOTICE, "relay: MMS write PTOC1.OpDlTmms = %d ms", (int) v);
    }
    return DATA_ACCESS_ERROR_SUCCESS;
}

static void
publishMode(int m)
{
    IedServer_updateInt32AttributeValue(server, daModSt, m);
    IedServer_updateInt32AttributeValue(server, daBeh, m);
    IedServer_updateInt32AttributeValue(server, daPtocBeh, m);
}

/* Runs before the client gets its answer (for direct control the operate
 * handler runs after it), so a bad mode value is refused here. */
static CheckHandlerResult
onModCheck(ControlAction action, void* param, MmsValue* ctlVal, bool test, bool interlockCheck)
{
    (void) action;
    (void) param;
    (void) interlockCheck;
    if (test || MmsValue_getType(ctlVal) != MMS_INTEGER)
        return CONTROL_VALUE_INVALID;
    int m = MmsValue_toInt32(ctlVal);
    if (m != MODE_ON && m != MODE_TEST) {
        rt_log(SLOG2_WARNING, "relay: LLN0.Mod = %d refused (only 1 = on and 3 = test)", m);
        return CONTROL_VALUE_INVALID;
    }
    return CONTROL_ACCEPTED;
}

/* LLN0.Mod direct control: 1 = on, 3 = test. Leaving test mode sets the
 * test input back to 0 A, so a fault left in the test input cannot trip the
 * relay in normal operation. */
static ControlHandlerResult
onMod(ControlAction action, void* param, MmsValue* ctlVal, bool test)
{
    (void) action;
    (void) param;
    if (test || MmsValue_getType(ctlVal) != MMS_INTEGER)
        return CONTROL_RESULT_FAILED;
    int m = MmsValue_toInt32(ctlVal);
    if (m != MODE_ON && m != MODE_TEST)
        return CONTROL_RESULT_FAILED;
    int old = atomic_exchange(&mode, m);
    if (old != m) {
        if (m == MODE_ON) {
            atomic_store(&simCurrent, 0.0f);
            IedServer_updateFloatAttributeValue(server, daSimA, 0.0f);
        }
        publishMode(m);
        rt_log(SLOG2_NOTICE, "relay: mode %s (LLN0.Mod over MMS)%s", m == MODE_TEST ? "TEST" : "ON",
               m == MODE_ON ? "; test input reset to 0 A" : "");
    }
    return CONTROL_RESULT_OK;
}

/* ---- GOOSE ---------------------------------------------------------------- */

static GoosePublisher pub;
static LinkedList dataSet;
static MmsValue* vTrip;
static MmsValue* vCount;
static MmsValue* vCurrent;
static MmsValue* vTime;
static uint32_t stNum = 1, sqNum = 0;  /* mirror of the publisher's counters, for logs */
static unsigned txErrors;

static void
gooseSend(void)
{
    if (GoosePublisher_publish(pub, dataSet) == -1)
        txErrors++;
    sqNum++;
}

/* ---- protection thread ---------------------------------------------------- */

static void*
protectionThread(void* arg)
{
    (void) arg;
    rt_timer_t tmr;
    char desc[48];

    if (rt_timer_start(&tmr, periodUs, fifoPrio) == -1) {
        rt_log(SLOG2_ERROR, "relay: timer setup failed: %s", strerror(errno));
        running = 0;
        return NULL;
    }
    rt_name_thread("protection");
    rt_log(SLOG2_INFO, "relay: protection thread %s, period %u us (CLOCK_MONOTONIC timer, pulses)",
           rt_sched_desc(desc, sizeof(desc)), periodUs);

    bool started = false, tripped = false;
    uint64_t pickupMs = 0;
    int32_t tripCount = 0;

    /* First message right away: stNum 1, sqNum 0, trip false. */
    uint64_t now = rt_now_ms();
    MmsValue_setUtcTimeMs(vTime, Hal_getTimeInMs());
    gooseSend();
    rt_log(SLOG2_INFO, "relay: first GOOSE message sent (stNum 1, sqNum 0, trip false)");
    uint32_t interval = heartbeatMs;
    uint64_t nextTx = now + interval;
    unsigned reopens = goosedev_reopen_count();

    while (running) {
        if (rt_timer_wait(&tmr) == -1)
            break;
        now = rt_now_ms();

        float i = atomic_load(&simCurrent);
        float thr = atomic_load(&threshold);
        bool stateChange = false;

        if (!started && i > thr) {
            started = true;
            pickupMs = now;
            rt_log(SLOG2_NOTICE, "relay: START  I=%.1f A > %.1f A, definite-time delay %d ms", i, thr,
                   (int) atomic_load(&opDelayMs));
            IedServer_lockDataModel(server);
            IedServer_updateBooleanAttributeValue(server, daStr, true);
            IedServer_updateUTCTimeAttributeValue(server, daStrT, Hal_getTimeInMs());
            IedServer_unlockDataModel(server);
        }
        else if (started && i <= thr) {
            started = false;
            IedServer_lockDataModel(server);
            IedServer_updateBooleanAttributeValue(server, daStr, false);
            IedServer_updateUTCTimeAttributeValue(server, daStrT, Hal_getTimeInMs());
            IedServer_unlockDataModel(server);
            if (tripped) {
                tripped = false;
                stateChange = true;
                rt_log(SLOG2_NOTICE, "relay: TRIP CLEARED  I=%.1f A <= %.1f A", i, thr);
            }
            else
                rt_log(SLOG2_INFO, "relay: start dropped out, no trip  I=%.1f A", i);
        }

        bool newTrip = false;
        if (started && !tripped && (now - pickupMs) >= (uint64_t) atomic_load(&opDelayMs)) {
            tripped = true;
            tripCount++;
            stateChange = true;
            newTrip = true;
        }

        if (stateChange) {
            /* Trip path: the GOOSE message goes out first, at this thread's
             * SCHED_FIFO priority. The write to /dev/goose is a QNX message, so
             * goose_guard handles it at this priority too (priority inheritance).
             * The MMS data model and the logs come after the send. */
            uint64_t utc = Hal_getTimeInMs();
            MmsValue_setBoolean(vTrip, tripped);
            MmsValue_setInt32(vCount, tripCount);
            MmsValue_setFloat(vCurrent, i);
            GoosePublisher_increaseStNum(pub);
            MmsValue_setUtcTimeMs(vTime, utc);
            stNum++;
            sqNum = 0;
            gooseSend();
            /* Fast retransmission (IEC 61850-8-1 idea): repeat after 10 ms, then
             * double the interval each time until it reaches the heartbeat. */
            interval = FAST_REPEAT_MS;
            nextTx = now + interval;

            IedServer_lockDataModel(server);
            IedServer_updateBooleanAttributeValue(server, daOp, tripped);
            IedServer_updateUTCTimeAttributeValue(server, daOpT, utc);
            IedServer_updateInt32AttributeValue(server, daOpCnt, tripCount);
            IedServer_unlockDataModel(server);

            if (newTrip)
                rt_log(SLOG2_WARNING, "relay: TRIP  I=%.1f A > %.1f A for the set delay of %d ms (trip #%d)", i,
                       thr, (int) atomic_load(&opDelayMs), (int) tripCount);
            rt_log(SLOG2_NOTICE, "relay: GOOSE state change sent stNum=%u trip=%s", stNum,
                   tripped ? "true" : "false");
        }
        else if (now >= nextTx) {
            gooseSend();
            if (interval < heartbeatMs) {
                interval *= 2;
                if (interval > heartbeatMs)
                    interval = heartbeatMs;
            }
            nextTx = now + interval;
        }

        unsigned n = goosedev_reopen_count();
        if (n != reopens) {
            reopens = n;
            rt_log(SLOG2_NOTICE, "relay: reopened %s (goose_guard restarted)", ifName);
        }
    }
    rt_timer_stop(&tmr);
    return NULL;
}

int
main(int argc, char** argv)
{
    int c;
    while ((c = getopt(argc, argv, "i:p:H:t:P:Ta:")) != -1) {
        switch (c) {
        case 'i': ifName = optarg; break;
        case 'p': tcpPort = atoi(optarg); break;
        case 'H': heartbeatMs = (uint32_t) atoi(optarg); break;
        case 't': periodUs = (uint32_t) atoi(optarg); break;
        case 'P': fifoPrio = atoi(optarg); break;
        case 'T': atomic_store(&mode, MODE_TEST); break;
        case 'a': pwFile = optarg; break;
        default:
            fprintf(stderr, "usage: %s [-i iface] [-p tcp_port] [-H heartbeat_ms] [-t period_us] [-P prio] [-T] [-a pwfile]\n",
                    argv[0]);
            return 1;
        }
    }
    if (heartbeatMs < 20 || periodUs < 1000) {
        fprintf(stderr, "heartbeat must be >= 20 ms and period >= 1000 us\n");
        return 1;
    }

    setvbuf(stdout, NULL, _IOLBF, 0);
    /* Block SIGINT/SIGTERM before any thread exists, so every thread inherits
     * the mask and only the main thread receives them, in sigwait() below. */
    sigset_t stopSignals;
    sigemptyset(&stopSignals);
    sigaddset(&stopSignals, SIGINT);
    sigaddset(&stopSignals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &stopSignals, NULL);
    rt_log_init("relay");
    rt_lock_memory();
    rt_log(SLOG2_INFO, "relay: starting pid %d uid %d, GOOSE on %s, MMS port %d, heartbeat %u ms",
           (int) getpid(), (int) getuid(), ifName, tcpPort, heartbeatMs);
    {
        /* The configured repeat intervals after a state change (not measured). */
        char sched[160];
        int len = snprintf(sched, sizeof(sched), "relay: GOOSE repeat intervals after a state change (configured):");
        for (uint32_t iv = FAST_REPEAT_MS; len < (int) sizeof(sched) - 16; iv *= 2) {
            if (iv >= heartbeatMs) {
                snprintf(sched + len, sizeof(sched) - (size_t) len, " %u ms, then every %u ms", heartbeatMs,
                         heartbeatMs);
                break;
            }
            len += snprintf(sched + len, sizeof(sched) - (size_t) len, " %u", iv);
        }
        rt_log(SLOG2_INFO, "%s", sched);
    }

    /* GOOSE publisher */
    CommParameters cp;
    memset(&cp, 0, sizeof(cp));
    cp.appId = TRIP_APP_ID;
    cp.vlanPriority = TRIP_VLAN_PRIO;
    memcpy(cp.dstAddress, TRIP_DST_MAC, 6);
    pub = GoosePublisher_create(&cp, ifName);
    if (pub == NULL) {
        rt_log(SLOG2_ERROR, "relay: cannot open GOOSE output %s", ifName);
        return 2;
    }
    GoosePublisher_setGoCbRef(pub, TRIP_GO_CB_REF);
    GoosePublisher_setDataSetRef(pub, TRIP_DATA_SET_REF);
    GoosePublisher_setGoID(pub, TRIP_GO_ID);
    GoosePublisher_setConfRev(pub, TRIP_CONF_REV);
    GoosePublisher_setTimeAllowedToLive(pub, 2 * heartbeatMs);

    vTrip = MmsValue_newBoolean(false);
    vCount = MmsValue_newIntegerFromInt32(0);
    vCurrent = MmsValue_newFloat(0.0f);
    vTime = MmsValue_newUtcTimeByMsTime(Hal_getTimeInMs());
    dataSet = LinkedList_create();
    LinkedList_add(dataSet, vTrip);
    LinkedList_add(dataSet, vCount);
    LinkedList_add(dataSet, vCurrent);
    LinkedList_add(dataSet, vTime);

    /* MMS server */
    IedModel* model = buildModel();
    IedServerConfig cfg = IedServerConfig_create();
    server = IedServer_createWithConfig(model, NULL, cfg);
    IedServerConfig_destroy(cfg);

    daStr = attr(model, "QNXRelayA/PTOC1.Str.general");
    daStrT = attr(model, "QNXRelayA/PTOC1.Str.t");
    daOp = attr(model, "QNXRelayA/PTOC1.Op.general");
    daOpT = attr(model, "QNXRelayA/PTOC1.Op.t");
    daOpCnt = attr(model, "QNXRelayA/PTOC1.OpCnt.stVal");
    DataAttribute* daSim = attr(model, "QNXRelayA/GGIO1.SimA.setMag.f");
    daSimA = daSim;
    DataAttribute* daThr = attr(model, "QNXRelayA/PTOC1.StrVal.setMag.f");
    DataAttribute* daDly = attr(model, "QNXRelayA/PTOC1.OpDlTmms.setMag.i");

    IedServer_updateFloatAttributeValue(server, daSim, atomic_load(&simCurrent));
    IedServer_updateFloatAttributeValue(server, daThr, atomic_load(&threshold));
    IedServer_updateInt32AttributeValue(server, daDly, atomic_load(&opDelayMs));
    daModSt = attr(model, "QNXRelayA/LLN0.Mod.stVal");
    daBeh = attr(model, "QNXRelayA/LLN0.Beh.stVal");
    daPtocBeh = attr(model, "QNXRelayA/PTOC1.Beh.stVal");
    publishMode(atomic_load(&mode));
    IedServer_updateInt32AttributeValue(server, attr(model, "QNXRelayA/LLN0.Health.stVal"), 1);
    DataObject* doMod = (DataObject*) IedModel_getModelNodeByObjectReference(model, "QNXRelayA/LLN0.Mod");
    IedServer_setPerformCheckHandler(server, doMod, onModCheck, NULL);
    IedServer_setControlHandler(server, doMod, onMod, NULL);
    if (pwFile != NULL && mms_auth_install(server, pwFile, "relay") != 0)
        return 3;
    IedServer_handleWriteAccess(server, daSim, onWrite, (void*) "SimA");
    IedServer_handleWriteAccess(server, daThr, onWrite, (void*) "StrVal");
    IedServer_handleWriteAccess(server, daDly, onWrite, (void*) "OpDlTmms");

    IedServer_start(server, tcpPort);
    if (!IedServer_isRunning(server)) {
        rt_log(SLOG2_ERROR, "relay: cannot start MMS server on port %d", tcpPort);
        return 3;
    }
    rt_log(SLOG2_INFO, "relay: MMS server listening on port %d, mode %s%s", tcpPort,
           atomic_load(&mode) == MODE_TEST ? "TEST (-T)" : "ON",
           pwFile ? "" : ", no MMS password (-a not given)");

    pthread_t th;
    int rc = rt_start_fifo_thread(&th, fifoPrio, protectionThread, NULL);
    if (rc != 0) {
        rt_log(SLOG2_ERROR, "relay: cannot start SCHED_FIFO thread at prio %d: %s", fifoPrio, strerror(rc));
        IedServer_stop(server);
        return 4;
    }

    int sig;
    sigwait(&stopSignals, &sig);
    running = 0;

    pthread_join(th, NULL);
    rt_log(SLOG2_INFO, "relay: stopping, last stNum=%u sqNum=%u, GOOSE send errors %u, MMS writes refused %u, "
           "associations refused %u", stNum, sqNum ? sqNum - 1 : 0, txErrors, atomic_load(&writesRefused), mms_auth_refused());
    IedServer_stop(server);
    IedServer_destroy(server);
    IedModel_destroy(model);
    GoosePublisher_destroy(pub);
    LinkedList_destroyDeep(dataSet, (LinkedListValueDeleteFunction) MmsValue_delete);
    return 0;
}
