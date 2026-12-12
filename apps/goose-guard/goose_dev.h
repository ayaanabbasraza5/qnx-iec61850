/*
 * goose_dev.h - interface of the /dev/goose resource manager (goose_guard).
 *
 *   write()  one complete Ethernet frame per call. The guard checks it is a
 *            GOOSE frame (EtherType 0x88B8, optionally inside an 802.1Q tag)
 *            to a GOOSE multicast address 01:0C:CD:01:xx:xx, sets the source
 *            MAC to the interface's MAC, and sends it. Other frames: EINVAL.
 *            With allowlist rules (-W), a writer may send only its APPID to
 *            its destination MAC: other frames EACCES. Over the per-writer
 *            rate limit (-r): EAGAIN.
 *   read()   one received GOOSE frame per call (needs O_RDONLY or O_RDWR).
 *            Blocks unless O_NONBLOCK; select()/poll() work. Frames whose
 *            GOOSE header cannot be parsed, and frames that go backwards in
 *            stNum/sqNum for an APPID already seen, are dropped (unless -R).
 *   devctl() the commands below. DCMD_GOOSE_GET_APPIDS returns, per APPID
 *            seen on the interface, the last stNum/sqNum passed to readers,
 *            its TAL, whether that frame is still inside its TAL, and the
 *            numbers of frames passed and dropped as old (used by goose_top).
 *            DCMD_GOOSE_TEST_HANG is for tests only: a guard started with -H
 *            stops serving inside this devctl and never replies, so the
 *            caller stays REPLY-blocked (scripts/supervise-test.sh uses it to
 *            show server-monitor terminating a hung guard). Without -H the
 *            guard refuses it with EPERM. DCMD_GOOSE_GET_AUTH returns the
 *            counters of the optional authentication (goose_guard -k).
 *   With -k the guard adds an authentication extension to every frame it
 *   sends and removes it from received frames after checking it; readers
 *   and writers always see plain frames.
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
    uint32_t txDenied;      /* writes refused by the APPID/MAC allowlist */
    uint32_t txRateLimited; /* writes refused by the rate limit */
    uint32_t rxMalformed;   /* received frames whose GOOSE header could not be parsed */
    uint32_t rxReplayDropped; /* received frames that went backwards in stNum/sqNum */
};

#define GOOSE_MAX_APPIDS 32

struct goose_appid_entry {
    uint16_t appid;
    uint8_t  inTal;         /* 1 if the last frame passed is still inside its TAL */
    uint8_t  pad;
    uint32_t stNum, sqNum;  /* of the last frame passed to readers */
    uint32_t tal;           /* its timeAllowedToLive in ms (0: none in the frame) */
    uint32_t passed;        /* frames of this APPID passed to readers */
    uint32_t dropped;       /* frames of this APPID dropped as old or replayed */
};

struct goose_appids {
    uint32_t count;
    struct goose_appid_entry e[GOOSE_MAX_APPIDS];
};

#define DCMD_GOOSE_GET_MAC   __DIOF(_DCMD_MISC, 0x60, struct goose_mac)
#define DCMD_GOOSE_GET_STATS __DIOF(_DCMD_MISC, 0x61, struct goose_stats)
#define DCMD_GOOSE_GET_APPIDS __DIOF(_DCMD_MISC, 0x62, struct goose_appids)
#define DCMD_GOOSE_TEST_HANG __DION(_DCMD_MISC, 0x63)   /* tests only, needs goose_guard -H */

/* Optional GOOSE authentication (goose_guard -k, docs/GOOSE_AUTH.md). The
 * command works with and without -k; enabled is 0 without it. */
struct goose_auth_stats {
    uint32_t enabled;       /* 1 if the guard was started with -k */
    uint8_t  keyId[4];      /* first 4 bytes of HMAC-SHA256(key, "goose_guard key id v1"); 0 when off */
    uint32_t txSigned;      /* frames sent with the extension */
    uint32_t rxAuthOk;      /* received frames whose MAC matched */
    uint32_t rxNoExt;       /* dropped: no extension */
    uint32_t rxBadExt;      /* dropped: CRC, length or layout of the extension wrong */
    uint32_t rxBadMac;      /* dropped: MAC did not match */
    uint32_t rxDenied;      /* dropped: APPID/destination not in the receive allowlist (-A) */
    uint32_t rxRateLimited; /* dropped: over the receive rate limit (-q), before the MAC check */
    uint32_t replayStore;   /* 1 if the replay state is in shared memory (kept over a guard restart) */
    uint32_t replayKept;    /* APPIDs taken over from the previous guard at start-up */
    uint32_t stateFile;     /* saved replay state (-s): one of GOOSE_STATEFILE_* */
    uint32_t stateLoaded;   /* APPIDs loaded from the state file at start-up */
    uint32_t stateSaves;    /* times the state file was written */
    uint32_t stateSaveErrors; /* failed writes of the state file */
};

#define GOOSE_STATEFILE_UNUSED   0   /* no -s */
#define GOOSE_STATEFILE_LOADED   1   /* read and accepted at start-up */
#define GOOSE_STATEFILE_MISSING  2   /* no file: started with an empty state */
#define GOOSE_STATEFILE_REJECTED 3   /* wrong owner, mode, size or MAC: started with an empty state */
#define GOOSE_STATEFILE_NOT_READ 4   /* shared memory still held the state of the previous guard */

#define DCMD_GOOSE_GET_AUTH  __DIOF(_DCMD_MISC, 0x64, struct goose_auth_stats)

/* Largest frame on the wire. With authentication on, the guard adds 56
 * bytes, so the largest frame a writer may send is 1518 - 56 = 1462 bytes. */
#define GOOSE_FRAME_MAX 1518

#endif
