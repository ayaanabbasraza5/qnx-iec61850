/*
 * qnx_rt.h - small QNX helpers shared by the relay and breaker programs:
 *   - event log: one line to stdout and the same text to a slog2 buffer
 *   - CLOCK_MONOTONIC time in ms / ns
 *   - a periodic CLOCK_MONOTONIC timer that delivers QNX pulses to a private
 *     channel, read with MsgReceivePulse()
 *   - a helper that starts a SCHED_FIFO thread at an explicit priority
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef QNX_RT_H
#define QNX_RT_H

#include <pthread.h>
#include <stdint.h>
#include <time.h>
#include <sys/slog2.h>

/* Logged by every program at start-up. */
#define RT_DISCLAIMER "Demonstration only. Not for use in a real substation or any safety-related system."

/* Register the slog2 buffer set `name` (one buffer, same name) and log
 * RT_DISCLAIMER. Returns 0 on success; stdout logging works even if it fails. */
int rt_log_init(const char* name);

/* Log one event: <text> on stdout and to slog2 (no time stamp on stdout).
 * severity is SLOG2_INFO, SLOG2_NOTICE, SLOG2_WARNING, ... */
void rt_log(uint8_t severity, const char* fmt, ...) __attribute__((format(printf, 2, 3)));

uint64_t rt_now_ns(void);   /* CLOCK_MONOTONIC */
uint64_t rt_now_ms(void);   /* CLOCK_MONOTONIC */

/* Periodic timer: CLOCK_MONOTONIC, period in microseconds, pulses at prio. */
typedef struct {
    int     chid;
    int     coid;
    timer_t tid;
} rt_timer_t;

int rt_timer_start(rt_timer_t* t, uint32_t period_us, int pulse_prio);
/* Block in MsgReceivePulse() until the next tick. Returns 0 or -1 on error. */
int rt_timer_wait(rt_timer_t* t);
void rt_timer_stop(rt_timer_t* t);

/* Start fn(arg) in a new SCHED_FIFO thread at priority prio. Returns 0 or errno. */
int rt_start_fifo_thread(pthread_t* th, int prio, void* (*fn)(void*), void* arg);

/* mlockall(MCL_CURRENT | MCL_FUTURE) and log the result. QNX 8.0 keeps all
 * process memory locked already, so this documents intent. */
void rt_lock_memory(void);

/* Name the calling thread (shown by pidin). */
void rt_name_thread(const char* name);

/* Describe the calling thread's policy and priority, e.g. "SCHED_FIFO prio 40". */
const char* rt_sched_desc(char* buf, int len);

#endif
