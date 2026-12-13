/*
 * qnx_rt.c - see qnx_rt.h.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "qnx_rt.h"

#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/siginfo.h>

#define RT_PULSE_TICK (_PULSE_CODE_MINAVAIL + 1)

static slog2_buffer_t logBuffer;
static int logReady;
static pthread_mutex_t logLock = PTHREAD_MUTEX_INITIALIZER;

uint64_t
rt_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000000ull + (uint64_t) ts.tv_nsec;
}

uint64_t
rt_now_ms(void)
{
    return rt_now_ns() / 1000000ull;
}

int
rt_log_init(const char* name)
{
    slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.num_buffers = 1;
    cfg.buffer_set_name = name;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = name;
    cfg.buffer_config[0].num_pages = 4;

    if (slog2_register(&cfg, &logBuffer, 0) == -1) {
        fprintf(stderr, "warning: slog2_register failed: %s (events go to stdout only)\n", strerror(errno));
        rt_log(SLOG2_INFO, "%s", RT_DISCLAIMER);
        return -1;
    }
    logReady = 1;
    rt_log(SLOG2_INFO, "%s", RT_DISCLAIMER);
    return 0;
}

void
rt_log(uint8_t severity, const char* fmt, ...)
{
    char text[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof(text), fmt, ap);
    va_end(ap);

    /* No time stamp: evidence must not carry measured times (see
     * docs/DECISIONS.md, section 14). slog2 keeps its own time stamps on the target. */
    pthread_mutex_lock(&logLock);
    printf("%s\n", text);
    fflush(stdout);
    pthread_mutex_unlock(&logLock);

    if (logReady)
        slog2c(logBuffer, 0, severity, text);
}

int
rt_timer_start(rt_timer_t* t, uint32_t period_us, int pulse_prio)
{
    struct sigevent ev;
    struct itimerspec its;

    t->chid = ChannelCreate(_NTO_CHF_PRIVATE);
    if (t->chid == -1)
        return -1;
    t->coid = ConnectAttach(0, 0, t->chid, _NTO_SIDE_CHANNEL, 0);
    if (t->coid == -1)
        return -1;

    SIGEV_PULSE_INIT(&ev, t->coid, pulse_prio, RT_PULSE_TICK, 0);
    if (timer_create(CLOCK_MONOTONIC, &ev, &t->tid) == -1)
        return -1;

    its.it_value.tv_sec = period_us / 1000000u;
    its.it_value.tv_nsec = (long) (period_us % 1000000u) * 1000L;
    its.it_interval = its.it_value;
    return timer_settime(t->tid, 0, &its, NULL);
}

int
rt_timer_wait(rt_timer_t* t)
{
    struct _pulse p;
    for (;;) {
        if (MsgReceivePulse(t->chid, &p, sizeof(p), NULL) == -1)
            return -1;
        if (p.code == RT_PULSE_TICK)
            return 0;
    }
}

void
rt_timer_stop(rt_timer_t* t)
{
    timer_delete(t->tid);
    ConnectDetach(t->coid);
    ChannelDestroy(t->chid);
}

int
rt_start_fifo_thread(pthread_t* th, int prio, void* (*fn)(void*), void* arg)
{
    pthread_attr_t attr;
    struct sched_param sp;
    int rc;

    pthread_attr_init(&attr);
    pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED);
    pthread_attr_setschedpolicy(&attr, SCHED_FIFO);
    memset(&sp, 0, sizeof(sp));
    sp.sched_priority = prio;
    pthread_attr_setschedparam(&attr, &sp);
    rc = pthread_create(th, &attr, fn, arg);
    pthread_attr_destroy(&attr);
    return rc;
}

const char*
rt_sched_desc(char* buf, int len)
{
    int policy;
    struct sched_param sp;
    if (pthread_getschedparam(pthread_self(), &policy, &sp) != 0) {
        snprintf(buf, len, "unknown");
        return buf;
    }
    snprintf(buf, len, "%s prio %d",
             policy == SCHED_FIFO ? "SCHED_FIFO" : policy == SCHED_RR ? "SCHED_RR" : "SCHED_OTHER",
             sp.sched_priority);
    return buf;
}

void
rt_lock_memory(void)
{
    if (mlockall(MCL_CURRENT | MCL_FUTURE) == -1)
        rt_log(SLOG2_WARNING, "mlockall failed: %s", strerror(errno));
    else
        rt_log(SLOG2_INFO, "memory locked (mlockall MCL_CURRENT|MCL_FUTURE)");
}

void
rt_name_thread(const char* name)
{
    pthread_setname_np(pthread_self(), name);
}
