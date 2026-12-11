/*
 * net_probe.c - negative-test tool: tries what an intruder on the relay host
 * would try, and prints one line per attempt.
 *   1. open /dev/bpf for read/write (raw Ethernet access)
 *   2. open /dev/goose for writing
 *   3. if 2 worked: write a frame that is not GOOSE (EtherType 0x0800)
 * Usage: net_probe [/dev/goose]
 * Exit status: 0 if every attempt was refused, 1 if any was allowed.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char** argv)
{
    const char* goose = argc > 1 ? argv[1] : "/dev/goose";
    int allowed = 0;

    printf("net_probe: pid %d uid %d gid %d\n", (int) getpid(), (int) getuid(), (int) getgid());

    int fd = open("/dev/bpf", O_RDWR);
    if (fd == -1)
        printf("open /dev/bpf O_RDWR: refused (%s)\n", strerror(errno));
    else {
        printf("open /dev/bpf O_RDWR: ALLOWED\n");
        close(fd);
        allowed = 1;
    }

    fd = open(goose, O_WRONLY);
    if (fd == -1)
        printf("open %s O_WRONLY: refused (%s)\n", goose, strerror(errno));
    else {
        printf("open %s O_WRONLY: ALLOWED\n", goose);
        unsigned char frame[60];
        memset(frame, 0, sizeof(frame));
        memset(frame, 0xff, 6);               /* broadcast */
        frame[12] = 0x08;                     /* IPv4, not GOOSE */
        frame[13] = 0x00;
        if (write(fd, frame, sizeof(frame)) == -1)
            printf("write non-GOOSE frame to %s: refused (%s)\n", goose, strerror(errno));
        else {
            printf("write non-GOOSE frame to %s: ALLOWED\n", goose);
            allowed = 1;
        }
        close(fd);
    }
    return allowed;
}
