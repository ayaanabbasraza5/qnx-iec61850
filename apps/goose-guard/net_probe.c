/*
 * net_probe.c - negative-test tool: tries what an intruder on the relay host
 * would try, and prints one line per attempt.
 *   1. open /dev/bpf for read/write (raw Ethernet access)
 *   2. open /dev/goose for writing
 *   3. if 2 worked: write a frame that is not GOOSE (EtherType 0x0800)
 * Usage: net_probe [/dev/goose]   the three attempts above
 *        net_probe -s              print goose_guard's counters (devctl, needs read access);
 *                                  with authentication on (goose_guard -k) one more line
 *        net_probe -A              write a well-formed GOOSE frame for APPID 0x3001 (the
 *                                  relay's); refused with EACCES unless an allowlist rule
 *                                  gives this uid that APPID
 *        net_probe -F N            write N GOOSE frames for test APPID 0x3fff to
 *                                  01:0c:cd:01:00:3f as fast as possible and count how
 *                                  many the guard's rate limit refused (EAGAIN)
 * Exit status: 0 if every attempt was refused (first form) or the command
 * worked; 1 if any attempt of the first form was allowed; 2 on other errors.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <devctl.h>

#include "goose_dev.h"

/* A minimal GOOSE frame: header plus a PDU with only t, stNum 1 and sqNum
 * (no data set, so no subscriber accepts it). */
static size_t
gooseFrame(unsigned char* f, unsigned appid, unsigned char lastMacByte, unsigned sq)
{
    static const unsigned char pdu[] = { 0x61, 0x13, 0x84, 0x08, 0, 0, 0, 0, 0, 0, 0, 0,
                                         0x85, 0x01, 0x01, 0x86, 0x04, 0, 0, 0, 0 };
    memset(f, 0, 64);
    unsigned char dst[6] = { 0x01, 0x0c, 0xcd, 0x01, 0x00, lastMacByte };
    memcpy(f, dst, 6);
    f[12] = 0x88;
    f[13] = 0xb8;
    f[14] = (unsigned char) (appid >> 8);
    f[15] = (unsigned char) appid;
    size_t len = 8 + sizeof(pdu);
    f[16] = 0;
    f[17] = (unsigned char) len;
    memcpy(f + 22, pdu, sizeof(pdu));
    f[22 + 17] = (unsigned char) (sq >> 24);
    f[22 + 18] = (unsigned char) (sq >> 16);
    f[22 + 19] = (unsigned char) (sq >> 8);
    f[22 + 20] = (unsigned char) sq;
    return 64;
}

static int
printStats(const char* dev)
{
    int fd = open(dev, O_RDONLY);
    struct goose_stats st;
    if (fd == -1 || devctl(fd, DCMD_GOOSE_GET_STATS, &st, sizeof(st), NULL) != EOK) {
        printf("goose_guard stats: cannot read %s (%s)\n", dev, strerror(errno));
        return 2;
    }
    printf("goose_guard stats (%s): txFrames=%u txRejected=%u txDenied=%u txRateLimited=%u rxFrames=%u "
           "rxMalformed=%u rxReplayDropped=%u rxDropped=%u openCount=%u\n",
           st.ifname, st.txFrames, st.txRejected, st.txDenied, st.txRateLimited, st.rxFrames, st.rxMalformed,
           st.rxReplayDropped, st.rxDropped, st.openCount);
    struct goose_auth_stats au;
    if (devctl(fd, DCMD_GOOSE_GET_AUTH, &au, sizeof(au), NULL) == EOK && au.enabled == 1)
        printf("goose_guard authentication on (key id %02x%02x%02x%02x): txSigned=%u rxAuthOk=%u rxNoExt=%u "
               "rxBadExt=%u rxBadMac=%u rxDenied=%u rxRateLimited=%u replayStore=%u stateFile=%u stateLoaded=%u "
               "stateSaves=%u stateSaveErrors=%u\n",
               au.keyId[0], au.keyId[1], au.keyId[2], au.keyId[3], au.txSigned, au.rxAuthOk, au.rxNoExt,
               au.rxBadExt, au.rxBadMac, au.rxDenied, au.rxRateLimited, au.replayStore, au.stateFile,
               au.stateLoaded, au.stateSaves, au.stateSaveErrors);
    close(fd);
    return 0;
}

static int
writeTest(const char* dev, unsigned appid, unsigned char macByte, int count)
{
    int fd = open(dev, O_WRONLY);
    if (fd == -1) {
        printf("open %s O_WRONLY: refused (%s)\n", dev, strerror(errno));
        return 2;
    }
    unsigned char f[64];
    int sent = 0, again = 0, other = 0, lastErr = 0;
    for (int i = 0; i < count; i++) {
        size_t n = gooseFrame(f, appid, macByte, (unsigned) i);
        if (write(fd, f, n) == (ssize_t) n)
            sent++;
        else if (errno == EAGAIN)
            again++;
        else {
            other++;
            lastErr = errno;
        }
    }
    printf("wrote %d GOOSE frames APPID 0x%04x to 01:0c:cd:01:00:%02x: %d sent, %d refused EAGAIN (rate limit), "
           "%d refused other%s%s\n", count, appid, macByte, sent, again, other, other ? ": " : "",
           other ? strerror(lastErr) : "");
    close(fd);
    return 0;
}

int
main(int argc, char** argv)
{
    if (argc > 1 && strcmp(argv[1], "-s") == 0)
        return printStats("/dev/goose");
    if (argc > 1 && strcmp(argv[1], "-A") == 0)
        return writeTest("/dev/goose", 0x3001, 0x30, 1);
    if (argc > 2 && strcmp(argv[1], "-F") == 0)
        return writeTest("/dev/goose", 0x3fff, 0x3f, atoi(argv[2]));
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
