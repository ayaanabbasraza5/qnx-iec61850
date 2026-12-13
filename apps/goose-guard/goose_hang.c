/*
 * goose_hang.c - test tool: make goose_guard hang (DCMD_GOOSE_TEST_HANG).
 *
 * Sends the test devctl to /dev/goose with a kernel timeout on the send and
 * the reply (TimerTimeout). A guard started with -H receives the devctl and
 * stops serving without replying, so this program stays REPLY-blocked. When
 * the timeout expires the kernel sends the guard an unblock pulse. The hung
 * guard does not handle it, so after server-monitor's limit the kernel tells
 * server-monitor, which kills the guard (scripts/guest/slm-a.xml, slm-b.xml);
 * slm then starts a new guard. The devctl returns with an error once the old
 * guard is gone, and this program prints it.
 * A guard started without -H refuses the devctl with EPERM.
 * For tests on the project's own QEMU guests only.
 *
 * Usage: goose_hang [-d /dev/goose] [-t timeout_ms]    (default 100 ms)
 * Exit status: 0 if the guard was gone when the devctl returned, 1 otherwise.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <devctl.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <time.h>
#include <unistd.h>

#include "goose_dev.h"

int
main(int argc, char** argv)
{
    const char* dev = "/dev/goose";
    unsigned timeoutMs = 100;
    int c;
    while ((c = getopt(argc, argv, "d:t:")) != -1) {
        switch (c) {
        case 'd': dev = optarg; break;
        case 't': timeoutMs = (unsigned) strtoul(optarg, NULL, 10); break;
        default:
            fprintf(stderr, "usage: %s [-d /dev/goose] [-t timeout_ms]\n", argv[0]);
            return 2;
        }
    }
    printf("goose_hang: Demonstration only. Not for use in a real substation or any safety-related system.\n");
    printf("goose_hang: test tool; asks the guard behind %s to hang (accepted only with goose_guard -H)\n", dev);
    fflush(stdout);
    int fd = open(dev, O_RDONLY);
    if (fd == -1) {
        printf("goose_hang: cannot open %s: %s\n", dev, strerror(errno));
        return 2;
    }
    uint64_t ns = (uint64_t) timeoutMs * 1000000u;
    if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &ns, NULL) == -1)
        printf("goose_hang: TimerTimeout failed: %s\n", strerror(errno));
    int rc = devctl(fd, DCMD_GOOSE_TEST_HANG, NULL, 0, NULL);
    printf("goose_hang: devctl returned: %s\n", rc == EOK ? "EOK" : strerror(rc));
    if (rc == EPERM) {
        printf("goose_hang: the guard refused the request (not started with -H)\n");
        return 1;
    }
    if (rc == ETIMEDOUT) {
        printf("goose_hang: the guard did not receive the request in time (busy or already hung)\n");
        return 1;
    }
    /* The guard replied only if it is still serving; check with a second devctl. */
    struct goose_stats st;
    ns = (uint64_t) timeoutMs * 1000000u;
    (void) TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &ns, NULL);
    int rc2 = devctl(fd, DCMD_GOOSE_GET_STATS, &st, sizeof(st), NULL);
    printf("goose_hang: the guard this program opened is %s (%s)\n", rc2 == EOK ? "still serving" : "gone",
           rc2 == EOK ? "EOK" : strerror(rc2));
    close(fd);
    return rc2 == EOK ? 1 : 0;
}
