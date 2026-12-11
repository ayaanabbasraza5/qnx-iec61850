/*
 * goose_top.c - show what goose_guard sees on its interface, once a second.
 *
 * Reads the guard's counters (DCMD_GOOSE_GET_STATS) and its per-APPID table
 * (DCMD_GOOSE_GET_APPIDS) from /dev/goose and prints, for each APPID: the
 * last stNum and sqNum passed to readers, whether the last frame is still
 * inside its time allowed to live (TAL), the TAL itself, and how many frames
 * were passed and dropped as old or replayed. Then the guard's drop counters.
 * It shows no times: only whether the last frame is within its TAL.
 *
 * Needs read access to /dev/goose (the breaker's uid and type on guest B, for
 * example: on -T breaker_t -u 1103:1100 goose_top).
 * Usage: goose_top [-d /dev/goose] [-n count]     -n: number of screens, then exit
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <devctl.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "goose_dev.h"

int
main(int argc, char** argv)
{
    const char* dev = "/dev/goose";
    int count = -1, c;
    while ((c = getopt(argc, argv, "d:n:")) != -1) {
        switch (c) {
        case 'd': dev = optarg; break;
        case 'n': count = atoi(optarg); break;
        default:
            fprintf(stderr, "usage: %s [-d /dev/goose] [-n count]\n", argv[0]);
            return 1;
        }
    }
    int fd = open(dev, O_RDONLY | O_NONBLOCK);
    if (fd == -1) {
        fprintf(stderr, "goose_top: cannot open %s: %s\n", dev, strerror(errno));
        return 2;
    }
    int tty = isatty(STDOUT_FILENO);
    for (int n = 0; count < 0 || n < count; n++) {
        struct goose_stats st;
        struct goose_appids tab;
        int e1 = devctl(fd, DCMD_GOOSE_GET_STATS, &st, sizeof(st), NULL);
        int e2 = devctl(fd, DCMD_GOOSE_GET_APPIDS, &tab, sizeof(tab), NULL);
        if (e1 != EOK || e2 != EOK) {
            fprintf(stderr, "goose_top: devctl on %s failed: %s\n", dev, strerror(e1 != EOK ? e1 : e2));
            return 3;
        }
        if (tty)
            printf("\033[H\033[2J");
        printf("goose_top: %s on %s   (Demonstration only. Not for use in a real substation.)\n", dev, st.ifname);
        printf("%-8s %10s %10s %-8s %8s %10s %10s\n", "APPID", "stNum", "sqNum", "in TAL", "TAL ms", "passed", "dropped");
        for (uint32_t i = 0; i < tab.count && i < GOOSE_MAX_APPIDS; i++) {
            const struct goose_appid_entry* a = &tab.e[i];
            printf("0x%04x   %10u %10u %-8s %8u %10u %10u\n", a->appid, a->stNum, a->sqNum,
                   a->tal == 0 ? "no TAL" : a->inTal ? "yes" : "NO", a->tal, a->passed, a->dropped);
        }
        if (tab.count == 0)
            printf("(no GOOSE frame seen yet)\n");
        printf("received %u, malformed %u, old/replayed %u, queue full %u | sent %u, refused: not GOOSE %u, "
               "allowlist %u, rate %u | open fds %u\n",
               st.rxFrames, st.rxMalformed, st.rxReplayDropped, st.rxDropped, st.txFrames, st.txRejected,
               st.txDenied, st.txRateLimited, st.openCount);
        fflush(stdout);
        if (count < 0 || n + 1 < count)
            sleep(1);
    }
    close(fd);
    return 0;
}
