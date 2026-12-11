/*
 * goose_dev.h - interface of the /dev/goose resource manager (goose_guard).
 *
 *   write()  one complete Ethernet frame per call. The guard checks it is a
 *            GOOSE frame (EtherType 0x88B8, optionally inside an 802.1Q tag)
 *            to a GOOSE multicast address 01:0C:CD:01:xx:xx, sets the source
 *            MAC to the interface's MAC, and sends it. Other frames: EINVAL.
 *   read()   one received GOOSE frame per call (needs O_RDONLY or O_RDWR).
 *            Blocks unless O_NONBLOCK; select()/poll() work.
 *   devctl() the commands below.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef GOOSE_DEV_H
#define GOOSE_DEV_H

#include <stdint.h>
#include <devctl.h>

struct goose_mac {
    uint8_t addr[6];
};

struct goose_stats {
    char     ifname[16];
    uint32_t txFrames;      /* frames sent */
    uint32_t txRejected;    /* writes refused by the frame check */
    uint32_t rxFrames;      /* GOOSE frames received from BPF */
    uint32_t rxDropped;     /* frames dropped because a reader's queue was full */
    uint32_t openCount;     /* currently open file descriptors */
};

#define DCMD_GOOSE_GET_MAC   __DIOF(_DCMD_MISC, 0x60, struct goose_mac)
#define DCMD_GOOSE_GET_STATS __DIOF(_DCMD_MISC, 0x61, struct goose_stats)

#define GOOSE_FRAME_MAX 1518

#endif
