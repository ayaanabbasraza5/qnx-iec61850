/*
 * goose_guard.c - /dev/goose resource manager: the only program that opens BPF.
 *
 * The guard opens /dev/bpf once for one network interface and serves
 * /dev/goose to other programs:
 *   - write(): send one GOOSE frame. The frame must be EtherType 0x88B8
 *     (optionally inside an 802.1Q tag) to a GOOSE multicast destination
 *     01:0C:CD:01:xx:xx; the source MAC is replaced by the interface MAC.
 *     Anything else is refused with EINVAL and counted.
 *   - read(): receive GOOSE frames (each reader has its own queue of 64 frames).
 *   - devctl(): DCMD_GOOSE_GET_MAC, DCMD_GOOSE_GET_STATS, DCMD_GOOSE_GET_APPIDS (goose_dev.h).
 *     DCMD_GOOSE_TEST_HANG (tests only, with -H): the guard stops serving and
 *     never replies, to test that server-monitor terminates a hung guard.
 * Clients never get the BPF descriptor, so they cannot send other frame types,
 * change the BPF filter or pick another interface.
 *
 * GOOSE firewall (review item B):
 *   - write allowlist: with one or more -W uid:appid:mac rules, a writer (by
 *     the effective uid it had when it opened /dev/goose) may send only the
 *     APPIDs and destination MACs listed for it; anything else: EACCES.
 *   - write rate limit: each writer uid may send at most -r frames per second
 *     (token bucket, burst = rate); over the limit: EAGAIN.
 *   - receive check: for each APPID the guard remembers stNum, sqNum and the
 *     header time t of the last frame it passed on. A frame with a lower
 *     stNum, or the same stNum and a sqNum that is not higher, is dropped as a
 *     replay, except a publisher restart (stNum 1, sqNum 0, newer t). With -k
 *     (t is authenticated) any newer t is a new publisher state and a frame
 *     with an older t is dropped whatever its counters (goose_replay_is_new()
 *     in goose_hdr.c). A frame whose GOOSE header cannot be parsed is dropped too. -R turns the receive
 *     check off (used to test the breaker's own check).
 *   All refusals and drops are counted in struct goose_stats. Without
 *   authentication (-k) a forged frame with higher counters still passes.
 *
 * Optional GOOSE authentication (-k keyfile; off by default, docs/GOOSE_AUTH.md).
 * It follows the idea of the IEC 62351-6 extension and does not comply with it.
 *   - send: after the checks above, the guard adds a 56-byte extension with an
 *     HMAC-SHA256 value (goose_auth.c) behind the APDU; Reserved1 low byte =
 *     56, Reserved2 = CRC-16 of the header. Writers send plain frames.
 *   - receive, in this order, so that a flood cannot make the guard compute
 *     an HMAC for a frame a cheap check would drop: frame size, GOOSE
 *     multicast destination and EtherType; GOOSE header parse; receive
 *     allowlist (-A appid:mac, if given); extension present, CRC, length and
 *     layout; receive rate limit per allowlist rule (-q, default 200
 *     frames/s); HMAC compared with CRYPTO_memcmp; then the replay check
 *     above; then the extension is removed and readers get the plain frame.
 *   - with -k the replay state lives in the shared memory object
 *     /dev/shmem/goose_guard.replay (owner the guard's uid, mode 600), so a
 *     guard restarted by slm keeps it; and an authenticated frame with a newer
 *     header time t is taken as a new state of a restarted publisher.
 *   - with -s statefile the replay state is also saved to a file (stNum,
 *     sqNum and t per APPID, with an HMAC-SHA256 under the key;
 *     goose_state.c) whenever stNum or t of an APPID changes, by a writer
 *     thread at priority 10 (temporary file, fsync, rename), so the receive
 *     path does no file I/O. At start-up, if the shared memory object is new
 *     (after a reboot), the file is read with the same checks as the key file.
 *     Missing: one info line. Wrong owner, mode, size or MAC: one warning. In
 *     both cases the guard starts with an empty state, as without -s.
 *   - key file: opened with O_NOFOLLOW; must be a regular file owned by the
 *     guard's uid, with no group or other permissions, at least 32 bytes (the
 *     first 32 are the key). Otherwise the guard logs one line and exits with
 *     6 (fail closed). The key is read once, never logged, and wiped on exit
 *     (SIGKILL excepted: then the kernel frees the memory).
 *   Without -k none of this runs: frames on the wire, log lines and counters
 *   are as without authentication.
 *
 * Usage: goose_guard -i <iface> [-d /dev/goose] [-m mode] [-g gid] [-U uid:gid] [-P prio]
 *                    [-W uid:appid:mac]... [-r frames_per_s] [-R] [-H]
 *                    [-k keyfile [-A appid:mac]... [-q frames_per_s] [-s statefile]]
 *   -m  permissions of /dev/goose (octal, default 0660)
 *   -g  group of /dev/goose (default: the guard's group)
 *   On a system with a security policy, a mount_point rule for /dev/goose in
 *   the policy sets owner, permissions and ACL instead (secpol_resmgr_attach).
 *   -U  switch to this uid:gid after BPF is open and /dev/goose is attached
 *       (for systems without a security policy; with secpol, start the guard
 *       as non-root instead and give it the abilities in the policy)
 *   -W  allow writer uid to send APPID appid (hex, e.g. 0x3001) to destination
 *       mac (01:0c:cd:01:00:30); repeat for more rules (at most 8)
 *   -r  per-writer rate limit in frames per second (default 200)
 *   -R  do not drop received frames that go backwards (testing only)
 *   -H  accept DCMD_GOOSE_TEST_HANG (testing only; never on the production image)
 *   -k  turn GOOSE authentication on with the 32-byte key in keyfile (not with -U)
 *   -A  with -k: accept received frames only for this APPID and destination MAC
 *       (repeat for more, at most 8); without -A every APPID is accepted
 *   -q  with -k: receive rate limit per -A rule (or for all frames without
 *       -A), frames per second, burst = rate (default 200, at most 100000)
 *   -s  with -k: save the replay state to this file and read it at start-up
 *       (the directory should be owned by the guard's uid, mode 700)
 *   -P  SCHED_FIFO priority of the guard thread and of its BPF input pulse
 *       (default 40, the relay's and breaker's trip priority)
 * One dispatch loop handles client messages and BPF input; with -s a second,
 * low-priority thread only writes the state file.
 * Hang detection: the dispatch channel is created by dispatch_create() with
 * _NTO_CHF_UNBLOCK (the resource manager library sets it), so the kernel
 * sends the guard an unblock pulse when a REPLY-blocked client times out or
 * is signalled. If the guard does not reply within server-monitor's limit,
 * server-monitor kills it and slm starts it again (scripts/guest/slm-a.xml).
 * Priorities: client messages are handled at the client thread's priority
 * (QNX message-passing priority inheritance, the channel default; the relay's
 * trip write and the breaker's read come from SCHED_FIFO 40 threads). BPF
 * input is signalled by io-sock with a pulse that the guard arms with
 * ionotify() at priority -P, so frames from the wire are copied to the
 * readers at that priority. io-sock's own receive path runs at io-sock's
 * priority, which this program does not control.
 * Events go to stdout and the slog2 buffer set "goose_guard".
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
struct goose_ocb;
#define IOFUNC_OCB_T struct goose_ocb
#include <sys/iofunc.h>
#include <sys/dispatch.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <ifaddrs.h>
#include <net/bpf.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <sys/stat.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <secpol/secpol.h>

#include "goose_auth.h"
#include "goose_dev.h"
#include "goose_hdr.h"
#include "goose_state.h"

#define QLEN 64

typedef struct goose_ocb {
    iofunc_ocb_t     hdr;          /* must be first */
    struct goose_ocb* next;
    unsigned         head, count;
    uint16_t         len[QLEN];
    uint8_t          frame[QLEN][GOOSE_FRAME_MAX];
    int              blockedRcvid; /* reader waiting in read(), 0 if none */
    size_t           blockedNbytes;
    iofunc_notify_t  notify[3];
    uid_t            uid;          /* writer identity: effective uid at open */
} goose_ocb_t;

/* ---- firewall state ------------------------------------------------------- */

#define MAX_RULES 8
static struct { uid_t uid; uint16_t appid; uint8_t mac[6]; } rules[MAX_RULES];
static int nRules;

#define MAX_WRITERS 16
static struct { uid_t uid; double tokens; uint64_t lastNs; int used; } writers[MAX_WRITERS];
static unsigned rateLimit = 200;     /* frames per second per writer uid */

#define MAX_APPIDS GOOSE_MAX_APPIDS
struct seen_entry {
    uint16_t appid; uint32_t stNum, sqNum, tal, passed, dropped; uint64_t t, lastNs; int used;
};
static struct seen_entry seenLocal[MAX_APPIDS];
static struct seen_entry* seen = seenLocal;   /* with -k: the shared memory object, if it works */
static int rxCheck = 1;
static int testHooks;                /* -H: accept DCMD_GOOSE_TEST_HANG */

/* ---- optional authentication (-k) ----------------------------------------- */

static int authOn;
static uint8_t authKey[GOOSE_KEY_LEN];
static struct goose_auth_stats auth;
static struct { uint16_t appid; uint8_t mac[6]; double tokens; uint64_t lastNs; } rxRules[MAX_RULES];
static int nRxRules;
static struct { double tokens; uint64_t lastNs; } rxAll;    /* bucket when there is no -A rule */
static unsigned rxRate = 200;        /* frames per second per -A rule */
#define RX_RATE_MAX 100000u

#define REPLAY_STORE "/goose_guard.replay"
#define REPLAY_MAGIC 0x47475250u     /* "GGRP" */
struct replay_store {
    uint32_t magic, version, size, pad;
    struct seen_entry e[MAX_APPIDS];
};

static const char* ifName;
static int bpfFd = -1;
static uint8_t ifMac[6];
static uint8_t* bpfBuf;
static u_int bpfBufLen;
static goose_ocb_t* ocbList;
static struct goose_stats stats;
static slog2_buffer_t logBuf;
static int logReady;

static void
glog(uint8_t sev, const char* fmt, ...)
{
    char text[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof(text), fmt, ap);
    va_end(ap);
    printf("goose_guard: %s\n", text);
    fflush(stdout);
    if (logReady)
        slog2c(logBuf, 0, sev, text);
}

/* ---- BPF ------------------------------------------------------------------ */

/* Accept GOOSE only: 0x88B8 at offset 12, or 0x8100 at 12 and 0x88B8 at 16. */
static struct bpf_insn gooseFilter[] = {
    BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 12),
    BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 0x88B8, 3, 0),
    BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 0x8100, 0, 3),
    BPF_STMT(BPF_LD + BPF_H + BPF_ABS, 16),
    BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 0x88B8, 0, 1),
    BPF_STMT(BPF_RET + BPF_K, (u_int) -1),
    BPF_STMT(BPF_RET + BPF_K, 0),
};

static int
getMac(const char* name, uint8_t* mac)
{
    struct ifaddrs *ifs, *i;
    int found = -1;
    if (getifaddrs(&ifs) == -1)
        return -1;
    for (i = ifs; i; i = i->ifa_next) {
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_LINK && strcmp(i->ifa_name, name) == 0) {
            struct sockaddr_dl* sdl = (struct sockaddr_dl*) i->ifa_addr;
            if (sdl->sdl_alen == 6) {
                memcpy(mac, LLADDR(sdl), 6);
                found = 0;
            }
        }
    }
    freeifaddrs(ifs);
    return found;
}

static int
openBpf(const char* name)
{
    char path[16];
    int fd = open("/dev/bpf", O_RDWR);
    for (int i = 0; fd == -1 && i < 16; i++) {
        snprintf(path, sizeof(path), "/dev/bpf%d", i);
        fd = open(path, O_RDWR);
    }
    if (fd == -1) {
        glog(SLOG2_ERROR, "cannot open /dev/bpf: %s", strerror(errno));
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, name, sizeof(ifr.ifr_name) - 1);
    u_int one = 1;
    u_int dirIn = BPF_D_IN;
    struct bpf_program prog = { sizeof(gooseFilter) / sizeof(gooseFilter[0]), gooseFilter };
    if (ioctl(fd, BIOCSETIF, &ifr) == -1 || ioctl(fd, BIOCIMMEDIATE, &one) == -1 ||
        ioctl(fd, BIOCSHDRCMPLT, &one) == -1 || ioctl(fd, BIOCSDIRECTION, &dirIn) == -1 ||
        ioctl(fd, BIOCSETF, &prog) == -1 || ioctl(fd, BIOCPROMISC, &one) == -1 ||
        ioctl(fd, BIOCGBLEN, &bpfBufLen) == -1) {
        glog(SLOG2_ERROR, "BPF setup on %s failed: %s", name, strerror(errno));
        close(fd);
        return -1;
    }
    int fl = fcntl(fd, F_GETFL);
    if (fl == -1 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) == -1) {
        glog(SLOG2_ERROR, "BPF non-blocking mode failed: %s", strerror(errno));
        close(fd);
        return -1;
    }
    bpfBuf = malloc(bpfBufLen);
    return bpfBuf ? fd : -1;
}

/* Is buf[0..n) a GOOSE frame to a GOOSE multicast address? */
static int
isGooseFrame(const uint8_t* b, size_t n)
{
    static const uint8_t prefix[4] = { 0x01, 0x0c, 0xcd, 0x01 };
    if (n < 26 || n > GOOSE_FRAME_MAX)
        return 0;
    if (memcmp(b, prefix, 4) != 0 || b[4] > 0x01)
        return 0;
    uint16_t et = (uint16_t) (b[12] << 8 | b[13]);
    if (et == 0x88B8)
        return 1;
    return et == 0x8100 && b[16] == 0x88 && b[17] == 0xB8;
}

/* ---- per-client queues ---------------------------------------------------- */

static void
deliver(const uint8_t* frame, size_t n)
{
    for (goose_ocb_t* o = ocbList; o; o = o->next) {
        if (!(o->hdr.ioflag & _IO_FLAG_RD))
            continue;
        if (o->blockedRcvid) {
            size_t m = n < o->blockedNbytes ? n : o->blockedNbytes;
            MsgReply(o->blockedRcvid, (long) m, frame, m);
            o->blockedRcvid = 0;
            continue;
        }
        if (o->count == QLEN) {         /* full: drop the oldest frame */
            o->head = (o->head + 1) % QLEN;
            o->count--;
            stats.rxDropped++;
        }
        unsigned slot = (o->head + o->count) % QLEN;
        memcpy(o->frame[slot], frame, n);
        o->len[slot] = (uint16_t) n;
        o->count++;
        if (IOFUNC_NOTIFY_INPUT_CHECK(o->notify, (int) o->count, 0))
            iofunc_notify_trigger(o->notify, (int) o->count, IOFUNC_NOTIFY_INPUT);
    }
}

static struct sigevent bpfEvent;   /* pulse from io-sock when BPF has input */

static uint64_t
nowNs(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t) ts.tv_sec * 1000000000ull + (uint64_t) ts.tv_nsec;
}

/* Log the first 10 events of a kind, then every 100th, so a flood cannot
 * fill the log. */
static int
logThis(uint32_t count)
{
    return count <= 10 || count % 100 == 0;
}

/* ---- saved replay state (-s, needs -k) -------------------------------------
 * The per-APPID stNum, sqNum and t are written to a file whenever stNum or t
 * of an APPID changes (not on heartbeats), and read at start-up when the
 * shared memory object is new (after a reboot). The receive path only copies
 * the table under a mutex and wakes a low-priority writer thread; it does no
 * file I/O. File format and MAC: goose_state.c. */
static const char* statePath;
static pthread_mutex_t stateLock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t stateCond = PTHREAD_COND_INITIALIZER;
static struct goose_state_entry statePending[GOOSE_STATE_MAX];
static unsigned statePendingN;
static int stateDirty;

/* Copy the APPID table for the writer thread (called from the receive path). */
static void
stateQueue(void)
{
    pthread_mutex_lock(&stateLock);
    unsigned n = 0;
    for (int i = 0; i < MAX_APPIDS && n < GOOSE_STATE_MAX; i++) {
        if (!seen[i].used)
            continue;
        statePending[n].appid = seen[i].appid;
        statePending[n].stNum = seen[i].stNum;
        statePending[n].sqNum = seen[i].sqNum;
        statePending[n].t = seen[i].t;
        n++;
    }
    statePendingN = n;
    stateDirty = 1;
    pthread_cond_signal(&stateCond);
    pthread_mutex_unlock(&stateLock);
}

/* Write the file: temporary file, fsync, rename, fsync of the directory. */
static const char*
stateWrite(const struct goose_state_entry* e, unsigned n)
{
    uint8_t buf[GOOSE_STATE_LEN];
    char tmp[PATH_MAX];
    if (goose_state_encode(authKey, e, n, buf) != GOOSE_STATE_OK)
        return "HMAC could not be computed";
    if (snprintf(tmp, sizeof(tmp), "%s.tmp", statePath) >= (int) sizeof(tmp))
        return "path too long";
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd == -1)
        return "cannot create the temporary file";
    const char* why = NULL;
    if (write(fd, buf, sizeof(buf)) != (ssize_t) sizeof(buf))
        why = "write failed";
    else if (fsync(fd) == -1)
        why = "fsync failed";
    if (close(fd) == -1 && why == NULL)
        why = "close failed";
    if (why == NULL && rename(tmp, statePath) == -1)
        why = "rename failed";
    if (why != NULL) {
        unlink(tmp);
        return why;
    }
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", statePath);
    char* slash = strrchr(dir, '/');
    if (slash != NULL) {
        *(slash == dir ? slash + 1 : slash) = '\0';
        int dfd = open(dir, O_RDONLY);
        if (dfd != -1) {
            (void) fsync(dfd);   /* best effort: not every file system syncs a directory */
            close(dfd);
        }
    }
    return NULL;
}

static void*
stateWriter(void* arg)
{
    (void) arg;
    struct goose_state_entry e[GOOSE_STATE_MAX];
    for (;;) {
        pthread_mutex_lock(&stateLock);
        while (!stateDirty)
            pthread_cond_wait(&stateCond, &stateLock);
        unsigned n = statePendingN;
        memcpy(e, statePending, sizeof(e));
        stateDirty = 0;
        pthread_mutex_unlock(&stateLock);
        const char* why = stateWrite(e, n);
        if (why == NULL) {
            auth.stateSaves++;
        }
        else {
            auth.stateSaveErrors++;
            if (logThis(auth.stateSaveErrors))
                glog(SLOG2_WARNING, "replay state file %s: %s (%s); not saved (%u failures so far)", statePath, why,
                     strerror(errno), auth.stateSaveErrors);
        }
    }
    return NULL;
}

/* Read the file at start-up into the (new, empty) APPID table. Missing file:
 * info line. Wrong owner, mode, size or MAC: one warning. In both cases the
 * guard starts with an empty table, as without -s. */
static void
stateLoad(void)
{
    int fd = open(statePath, O_RDONLY | O_NOFOLLOW);
    if (fd == -1) {
        if (errno == ENOENT) {
            auth.stateFile = GOOSE_STATEFILE_MISSING;
            glog(SLOG2_INFO, "replay state file %s not found; starting with an empty replay state", statePath);
        }
        else {
            auth.stateFile = GOOSE_STATEFILE_REJECTED;
            glog(SLOG2_WARNING, "replay state file %s: cannot open (%s); starting with an empty replay state",
                 statePath, strerror(errno));
        }
        return;
    }
    struct stat st;
    memset(&st, 0, sizeof(st));
    uint8_t buf[GOOSE_STATE_LEN];
    struct goose_state_entry e[GOOSE_STATE_MAX];
    unsigned n = 0;
    const char* why = NULL;
    if (fstat(fd, &st) == -1)
        why = "fstat failed";
    else if (!S_ISREG(st.st_mode))
        why = "not a regular file";
    else if (st.st_uid != geteuid())
        why = "not owned by the guard's uid";
    else if ((st.st_mode & 077) != 0)
        why = "group or others have permissions on it";
    else if (st.st_size != GOOSE_STATE_LEN)
        why = "wrong size";
    else if (read(fd, buf, sizeof(buf)) != (ssize_t) sizeof(buf))
        why = "read failed";
    else {
        enum goose_state_result r = goose_state_decode(authKey, buf, sizeof(buf), e, &n);
        if (r != GOOSE_STATE_OK)
            why = goose_state_result_text(r);
    }
    close(fd);
    if (why != NULL) {
        auth.stateFile = GOOSE_STATEFILE_REJECTED;
        glog(SLOG2_WARNING, "replay state file %s: %s (owner uid %d, mode %03o, %ld bytes); starting with an empty "
             "replay state", statePath, why, (int) st.st_uid, (unsigned) (st.st_mode & 0777), (long) st.st_size);
        return;
    }
    memset(seen, 0, MAX_APPIDS * sizeof(seen[0]));
    for (unsigned i = 0; i < n && i < MAX_APPIDS; i++) {
        seen[i].used = 1;
        seen[i].appid = e[i].appid;
        seen[i].stNum = e[i].stNum;
        seen[i].sqNum = e[i].sqNum;
        seen[i].t = e[i].t;
    }
    auth.stateFile = GOOSE_STATEFILE_LOADED;
    auth.stateLoaded = n;
    glog(SLOG2_INFO, "replay state file %s: %u APPID(s) loaded", statePath, n);
}

/* Replay check of a parsed frame. Returns 1 to pass the frame on, 0 to drop it. */
static int
rxReplay(const struct goose_hdr* h, const uint8_t* frame)
{
    int i, freeSlot = -1;
    for (i = 0; i < MAX_APPIDS; i++) {
        if (seen[i].used && seen[i].appid == h->appid)
            break;
        if (!seen[i].used && freeSlot == -1)
            freeSlot = i;
    }
    if (i == MAX_APPIDS) {
        if (freeSlot != -1) {
            seen[freeSlot].used = 1;
            seen[freeSlot].appid = h->appid;
            seen[freeSlot].stNum = h->stNum;
            seen[freeSlot].sqNum = h->sqNum;
            seen[freeSlot].t = h->t;
            seen[freeSlot].tal = h->tal;
            seen[freeSlot].lastNs = nowNs();
            seen[freeSlot].passed = 1;
            if (statePath != NULL)
                stateQueue();
        }
        return 1;
    }
    /* The rule is in goose_hdr.c (host unit test). With -k every frame here is
     * authenticated, so t can be trusted: any newer t is a new state of the
     * publisher, and an older t marks an old frame whatever its counters. */
    int isNew = goose_replay_is_new(seen[i].stNum, seen[i].sqNum, seen[i].t, h, authOn);
    if (rxCheck && !isNew) {
        stats.rxReplayDropped++;
        seen[i].dropped++;
        if (logThis(stats.rxReplayDropped))
            glog(SLOG2_WARNING,
                 "dropped GOOSE appId 0x%04x stNum %u sqNum %u from %02x:%02x:%02x:%02x:%02x:%02x: last passed "
                 "stNum %u sqNum %u (replay or old frame, %u dropped so far)",
                 h->appid, h->stNum, h->sqNum, frame[6], frame[7], frame[8], frame[9], frame[10], frame[11],
                 seen[i].stNum, seen[i].sqNum, stats.rxReplayDropped);
        return 0;
    }
    if (isNew) {
        int changed = h->stNum != seen[i].stNum || h->t != seen[i].t;
        seen[i].stNum = h->stNum;
        seen[i].sqNum = h->sqNum;
        seen[i].t = h->t;
        if (changed && statePath != NULL)
            stateQueue();
    }
    seen[i].tal = h->tal;
    seen[i].lastNs = nowNs();
    seen[i].passed++;
    return 1;
}

/* Receive-side check without authentication. Returns 1 to pass the frame on, 0 to drop it. */
static int
rxAccept(const uint8_t* frame, size_t n)
{
    struct goose_hdr h;
    if (goose_hdr_parse(frame, n, &h) == -1) {
        stats.rxMalformed++;
        if (logThis(stats.rxMalformed))
            glog(SLOG2_WARNING, "dropped a %u-byte frame: GOOSE header cannot be parsed (%u so far)", (unsigned) n,
                 stats.rxMalformed);
        return 0;
    }
    return rxReplay(&h, frame);
}

/* Token bucket of the receive rate limit (with -k). Returns 1 if the frame may
 * go on to the HMAC check. */
static int
rxTake(double* tokens, uint64_t* lastNs)
{
    uint64_t now = nowNs();
    if (*lastNs == 0)
        *tokens = rxRate;
    else
        *tokens += (double) (now - *lastNs) * rxRate / 1e9;
    if (*tokens > rxRate)
        *tokens = rxRate;
    *lastNs = now;
    if (*tokens < 1.0)
        return 0;
    *tokens -= 1.0;
    return 1;
}

static void
rxDropLog(uint32_t count, size_t n, const struct goose_hdr* h, const uint8_t* f, const char* why)
{
    if (logThis(count))
        glog(SLOG2_WARNING,
             "dropped a %u-byte GOOSE frame appId 0x%04x stNum %u sqNum %u from %02x:%02x:%02x:%02x:%02x:%02x: %s "
             "(%u so far)",
             (unsigned) n, h->appid, h->stNum, h->sqNum, f[6], f[7], f[8], f[9], f[10], f[11], why, count);
}

/* Receive path with authentication (-k): cheap checks first, then the HMAC,
 * then the replay check, then the extension is removed. */
static void
rxAuthenticated(uint8_t* f, size_t n)
{
    struct goose_hdr h;
    if (!isGooseFrame(f, n) || goose_hdr_parse(f, n, &h) == -1) {
        stats.rxMalformed++;
        if (logThis(stats.rxMalformed))
            glog(SLOG2_WARNING, "dropped a %u-byte frame: not a GOOSE multicast frame or header cannot be parsed "
                 "(%u so far)", (unsigned) n, stats.rxMalformed);
        return;
    }
    double* tokens = &rxAll.tokens;
    uint64_t* last = &rxAll.lastNs;
    if (nRxRules > 0) {
        int r;
        for (r = 0; r < nRxRules; r++)
            if (rxRules[r].appid == h.appid && memcmp(rxRules[r].mac, h.dst, 6) == 0)
                break;
        if (r == nRxRules) {
            rxDropLog(++auth.rxDenied, n, &h, f, "APPID/destination not in the receive allowlist");
            return;
        }
        tokens = &rxRules[r].tokens;
        last = &rxRules[r].lastNs;
    }
    enum goose_auth_result ar = goose_auth_check(f, n);
    if (ar == GOOSE_AUTH_NO_EXT) {
        rxDropLog(++auth.rxNoExt, n, &h, f, "no authentication extension");
        return;
    }
    if (ar != GOOSE_AUTH_OK) {
        rxDropLog(++auth.rxBadExt, n, &h, f, goose_auth_result_text(ar));
        return;
    }
    if (!rxTake(tokens, last)) {
        rxDropLog(++auth.rxRateLimited, n, &h, f, "over the receive rate limit, MAC not checked");
        return;
    }
    if (goose_auth_verify(f, n, authKey) != GOOSE_AUTH_OK) {
        rxDropLog(++auth.rxBadMac, n, &h, f, "MAC does not match (not signed with this guard's key, or changed)");
        return;
    }
    auth.rxAuthOk++;
    if (!rxReplay(&h, f))
        return;
    goose_auth_strip(f, &n);
    deliver(f, n);
}

/* Write-side checks: allowlist, then rate limit. Returns EOK or an errno. */
static int
txCheck(goose_ocb_t* o, const uint8_t* frame, size_t n, int pid)
{
    if (nRules > 0) {
        uint16_t appid;
        const uint8_t* dst;
        int ok = 0;
        if (goose_hdr_addr(frame, n, &appid, &dst) == 0) {
            for (int i = 0; i < nRules && !ok; i++)
                ok = rules[i].uid == o->uid && rules[i].appid == appid && memcmp(rules[i].mac, dst, 6) == 0;
        }
        if (!ok) {
            stats.txDenied++;
            if (logThis(stats.txDenied))
                glog(SLOG2_WARNING, "refused a write from pid %d uid %d: APPID/destination not allowed for this uid",
                     pid, (int) o->uid);
            return EACCES;
        }
    }
    int w, freeSlot = -1;
    for (w = 0; w < MAX_WRITERS; w++) {
        if (writers[w].used && writers[w].uid == o->uid)
            break;
        if (!writers[w].used && freeSlot == -1)
            freeSlot = w;
    }
    uint64_t now = nowNs();
    if (w == MAX_WRITERS) {
        if (freeSlot == -1)
            return EAGAIN;
        w = freeSlot;
        writers[w].used = 1;
        writers[w].uid = o->uid;
        writers[w].tokens = rateLimit;
        writers[w].lastNs = now;
    }
    writers[w].tokens += (double) (now - writers[w].lastNs) * rateLimit / 1e9;
    if (writers[w].tokens > rateLimit)
        writers[w].tokens = rateLimit;
    writers[w].lastNs = now;
    if (writers[w].tokens < 1.0) {
        stats.txRateLimited++;
        if (logThis(stats.txRateLimited))
            glog(SLOG2_WARNING, "refused a write from pid %d uid %d: over %u frames/s (%u refused so far)", pid,
                 (int) o->uid, rateLimit, stats.txRateLimited);
        return EAGAIN;
    }
    writers[w].tokens -= 1.0;
    return EOK;
}

static void
drainBpf(void)
{
    for (;;) {
        ssize_t got = read(bpfFd, bpfBuf, bpfBufLen);
        if (got <= 0)
            break;
        uint8_t* p = bpfBuf;
        while (p < bpfBuf + got) {
            struct bpf_hdr* h = (struct bpf_hdr*) p;
            if (h->bh_caplen == h->bh_datalen && h->bh_caplen <= GOOSE_FRAME_MAX) {
                stats.rxFrames++;
                if (authOn)
                    rxAuthenticated(p + h->bh_hdrlen, h->bh_caplen);
                else if (rxAccept(p + h->bh_hdrlen, h->bh_caplen))
                    deliver(p + h->bh_hdrlen, h->bh_caplen);
            }
            else if (logThis(++stats.rxMalformed))
                glog(SLOG2_WARNING, "dropped a %u-byte frame: truncated by BPF or above %d bytes (%u so far)",
                     (unsigned) h->bh_datalen, GOOSE_FRAME_MAX, stats.rxMalformed);
            p += BPF_WORDALIGN(h->bh_hdrlen + h->bh_caplen);
        }
    }
}

/* Arm the input notification; if input is already there, read it and arm
 * again, so no frame waits for a pulse that will not come. */
static int
armBpf(void)
{
    for (;;) {
        int r = ionotify(bpfFd, _NOTIFY_ACTION_POLLARM, _NOTIFY_COND_INPUT, &bpfEvent);
        if (r == -1)
            return -1;
        if (!(r & _NOTIFY_COND_INPUT))
            return 0;
        drainBpf();
    }
}

static int
onBpfPulse(message_context_t* ctp, int code, unsigned flags, void* handle)
{
    (void) ctp;
    (void) code;
    (void) flags;
    (void) handle;
    drainBpf();
    if (armBpf() == -1)
        glog(SLOG2_ERROR, "ionotify on BPF failed: %s", strerror(errno));
    return 0;
}

/* ---- resource manager handlers -------------------------------------------- */

static goose_ocb_t*
ocbCalloc(resmgr_context_t* ctp, iofunc_attr_t* attr)
{
    (void) ctp;
    (void) attr;
    goose_ocb_t* o = calloc(1, sizeof(*o));
    struct _client_info cinfo;
    if (o && ConnectClientInfo(ctp->info.scoid, &cinfo, 0) == -1) {
        free(o);
        return NULL;
    }
    if (o) {
        o->uid = cinfo.cred.euid;
        IOFUNC_NOTIFY_INIT(o->notify);
        o->next = ocbList;
        ocbList = o;
        stats.openCount++;
    }
    return o;
}

static void
ocbFree(goose_ocb_t* o)
{
    for (goose_ocb_t** pp = &ocbList; *pp; pp = &(*pp)->next) {
        if (*pp == o) {
            *pp = o->next;
            break;
        }
    }
    stats.openCount--;
    free(o);
}

static int
ioRead(resmgr_context_t* ctp, io_read_t* msg, goose_ocb_t* o)
{
    int status = iofunc_read_verify(ctp, msg, &o->hdr, NULL);
    if (status != EOK)
        return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE)
        return ENOSYS;
    if (o->count > 0) {
        unsigned slot = o->head;
        size_t n = o->len[slot] < msg->i.nbytes ? o->len[slot] : msg->i.nbytes;
        o->head = (o->head + 1) % QLEN;
        o->count--;
        MsgReply(ctp->rcvid, (long) n, o->frame[slot], n);
        return _RESMGR_NOREPLY;
    }
    if (o->hdr.ioflag & O_NONBLOCK)
        return EAGAIN;
    if (o->blockedRcvid)
        return EBUSY;
    o->blockedRcvid = ctp->rcvid;
    o->blockedNbytes = msg->i.nbytes;
    return _RESMGR_NOREPLY;
}

static int
ioWrite(resmgr_context_t* ctp, io_write_t* msg, goose_ocb_t* o)
{
    uint8_t frame[GOOSE_FRAME_MAX];
    int status = iofunc_write_verify(ctp, msg, &o->hdr, NULL);
    if (status != EOK)
        return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE)
        return ENOSYS;
    size_t n = _IO_WRITE_GET_NBYTES(msg);
    if (n > sizeof(frame) || resmgr_msgget(ctp, frame, n, sizeof(msg->i)) != (ssize_t) n ||
        !isGooseFrame(frame, n)) {
        if (stats.txRejected++ < 5)
            glog(SLOG2_WARNING, "refused a %u-byte write from pid %d: not a GOOSE frame", (unsigned) n,
                 ctp->info.pid);
        return EINVAL;
    }
    status = txCheck(o, frame, n, ctp->info.pid);
    if (status != EOK)
        return status;
    size_t wire = n;
    if (authOn) {
        enum goose_auth_result r = goose_auth_seal(frame, &wire, sizeof(frame), authKey);
        if (r != GOOSE_AUTH_OK) {
            stats.txRejected++;
            if (logThis(stats.txRejected))
                glog(SLOG2_WARNING, "refused a %u-byte write from pid %d: cannot add the authentication extension (%s)",
                     (unsigned) n, ctp->info.pid, goose_auth_result_text(r));
            return r == GOOSE_AUTH_TOO_LONG ? EMSGSIZE : r == GOOSE_AUTH_BAD_MAC ? EIO : EINVAL;
        }
    }
    memcpy(frame + 6, ifMac, 6);
    if (write(bpfFd, frame, wire) != (ssize_t) wire)
        return errno ? errno : EIO;
    stats.txFrames++;
    if (authOn)
        auth.txSigned++;
    _IO_SET_WRITE_NBYTES(ctp, (long) n);
    return EOK;
}

static int
ioDevctl(resmgr_context_t* ctp, io_devctl_t* msg, goose_ocb_t* o)
{
    int status = iofunc_devctl_default(ctp, msg, &o->hdr);
    if (status != _RESMGR_DEFAULT)
        return status;
    void* data = _DEVCTL_DATA(msg->i);
    size_t n;
    switch (msg->i.dcmd) {
    case DCMD_GOOSE_GET_MAC:
        n = sizeof(struct goose_mac);
        memcpy(((struct goose_mac*) data)->addr, ifMac, 6);
        break;
    case DCMD_GOOSE_GET_STATS:
        n = sizeof(struct goose_stats);
        memcpy(data, &stats, n);
        break;
    case DCMD_GOOSE_GET_APPIDS: {
        struct goose_appids* t = data;
        uint64_t now = nowNs();
        n = sizeof(*t);
        memset(t, 0, n);
        for (int i = 0; i < MAX_APPIDS; i++) {
            if (!seen[i].used)
                continue;
            struct goose_appid_entry* e = &t->e[t->count++];
            e->appid = seen[i].appid;
            e->stNum = seen[i].stNum;
            e->sqNum = seen[i].sqNum;
            e->tal = seen[i].tal;
            e->inTal = seen[i].tal != 0 && now - seen[i].lastNs <= (uint64_t) seen[i].tal * 1000000u;
            e->passed = seen[i].passed;
            e->dropped = seen[i].dropped;
        }
        break;
    }
    case DCMD_GOOSE_GET_AUTH:
        n = sizeof(struct goose_auth_stats);
        memcpy(data, &auth, n);
        break;
    case DCMD_GOOSE_TEST_HANG:
        if (!testHooks) {
            glog(SLOG2_WARNING, "refused a test hang request from pid %d: guard not started with -H", ctp->info.pid);
            return EPERM;
        }
        /* Test only: stop serving without replying. The caller stays
         * REPLY-blocked; when it times out, the kernel sends this channel an
         * unblock pulse that nobody receives, and server-monitor acts. */
        glog(SLOG2_WARNING, "TEST: hang requested by pid %d; the guard stops serving until it is killed",
             ctp->info.pid);
        for (;;)
            sleep(3600);
    default:
        return ENOSYS;
    }
    msg->o.ret_val = 0;
    msg->o.nbytes = (uint32_t) n;
    return _RESMGR_PTR(ctp, &msg->o, sizeof(msg->o) + n);
}

static int
ioNotify(resmgr_context_t* ctp, io_notify_t* msg, goose_ocb_t* o)
{
    int trig = _NOTIFY_COND_OUTPUT;
    if (o->count > 0)
        trig |= _NOTIFY_COND_INPUT;
    return iofunc_notify(ctp, msg, o->notify, trig, NULL, NULL);
}

static int
ioUnblock(resmgr_context_t* ctp, io_pulse_t* msg, goose_ocb_t* o)
{
    (void) msg;
    if (o->blockedRcvid == ctp->rcvid) {
        MsgError(o->blockedRcvid, EINTR);
        o->blockedRcvid = 0;
        return _RESMGR_NOREPLY;
    }
    return _RESMGR_DEFAULT;
}

static int
ioCloseOcb(resmgr_context_t* ctp, void* reserved, goose_ocb_t* o)
{
    if (o->blockedRcvid) {
        MsgError(o->blockedRcvid, EBADF);
        o->blockedRcvid = 0;
    }
    iofunc_notify_remove(ctp, o->notify);
    return iofunc_close_ocb_default(ctp, reserved, &o->hdr);
}

/* ---- authentication set-up (-k) ------------------------------------------ */

static void
wipeKey(void)
{
    goose_mac_wipe(authKey, sizeof(authKey));
}

static void
onTermSignal(int sig)
{
    (void) sig;
    wipeKey();
    _exit(0);
}

/* Read the key once. Returns 0, or -1 after one log line that names the
 * reason (never the key). */
static int
loadKey(const char* path)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd == -1) {
        glog(SLOG2_ERROR, "authentication key %s: cannot open (%s); not starting", path, strerror(errno));
        return -1;
    }
    struct stat st;
    memset(&st, 0, sizeof(st));
    const char* why = NULL;
    if (fstat(fd, &st) == -1)
        why = "fstat failed";
    else if (!S_ISREG(st.st_mode))
        why = "not a regular file";
    else if (st.st_uid != geteuid())
        why = "not owned by the guard's uid";
    else if ((st.st_mode & 077) != 0)
        why = "group or others have permissions on it";
    else if (st.st_size < GOOSE_KEY_LEN)
        why = "shorter than 32 bytes";
    else if (read(fd, authKey, sizeof(authKey)) != (ssize_t) sizeof(authKey))
        why = "read failed";
    close(fd);
    if (why != NULL) {
        wipeKey();
        glog(SLOG2_ERROR, "authentication key %s: %s (owner uid %d, mode %03o, %ld bytes; guard uid %d); not starting",
             path, why, (int) st.st_uid, (unsigned) (st.st_mode & 0777), (long) st.st_size, (int) geteuid());
        return -1;
    }
    return 0;
}

/* With -k: keep the replay state in a shared memory object, so a guard that
 * slm restarts continues with it. On any problem the state stays in this
 * process only (as without -k) and one warning is logged. */
/* Returns 1 if the replay state is new (object created or re-initialised, or
 * kept in this process only), 0 if the previous guard's state was kept. */
static int
replayStoreOpen(void)
{
    int fd = shm_open(REPLAY_STORE, O_RDWR | O_CREAT, 0600);
    if (fd == -1) {
        glog(SLOG2_WARNING, "replay state: cannot open shared memory %s (%s); kept in this process only",
             REPLAY_STORE, strerror(errno));
        return 1;
    }
    struct stat st;
    const char* why = NULL;
    if (fstat(fd, &st) == -1)
        why = "fstat failed";
    else if (st.st_uid != geteuid() || (st.st_mode & 077) != 0)
        why = "not owned by the guard's uid or open to others";
    else if (st.st_size != 0 && st.st_size != (off_t) sizeof(struct replay_store))
        why = "unexpected size";
    else if (st.st_size == 0 && ftruncate(fd, sizeof(struct replay_store)) == -1)
        why = "ftruncate failed";
    if (why != NULL) {
        close(fd);
        glog(SLOG2_WARNING, "replay state: shared memory %s %s; kept in this process only", REPLAY_STORE, why);
        return 1;
    }
    struct replay_store* rs = mmap(NULL, sizeof(*rs), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (rs == MAP_FAILED) {
        glog(SLOG2_WARNING, "replay state: mmap of %s failed (%s); kept in this process only", REPLAY_STORE,
             strerror(errno));
        return 1;
    }
    int fresh = 0;
    if (rs->magic != REPLAY_MAGIC || rs->version != 1 || rs->size != sizeof(*rs)) {
        memset(rs, 0, sizeof(*rs));
        rs->magic = REPLAY_MAGIC;
        rs->version = 1;
        rs->size = sizeof(*rs);
        fresh = 1;
    }
    unsigned kept = 0;
    for (int i = 0; i < MAX_APPIDS; i++)
        kept += rs->e[i].used ? 1u : 0u;
    seen = rs->e;
    auth.replayStore = 1;
    auth.replayKept = kept;
    glog(SLOG2_INFO, "replay state in shared memory %s: %u APPID(s) kept from the previous guard", REPLAY_STORE, kept);
    return fresh;
}

int
main(int argc, char** argv)
{
    const char* devPath = "/dev/goose";
    mode_t mode = 0660;
    int devGid = -1;
    int dropUid = -1, dropGid = -1;
    int prio = 40;
    const char* keyPath = NULL;
    int rxRateSet = 0;
    int c;
    while ((c = getopt(argc, argv, "i:d:m:g:U:P:W:r:RHk:A:q:s:")) != -1) {
        switch (c) {
        case 'i': ifName = optarg; break;
        case 'd': devPath = optarg; break;
        case 'm': mode = (mode_t) strtoul(optarg, NULL, 8); break;
        case 'g': devGid = atoi(optarg); break;
        case 'P': prio = atoi(optarg); break;
        case 'r': rateLimit = (unsigned) atoi(optarg); break;
        case 'R': rxCheck = 0; break;
        case 'H': testHooks = 1; break;
        case 'W': {
            unsigned u, ap, m[6];
            if (nRules == MAX_RULES ||
                sscanf(optarg, "%u:%x:%x:%x:%x:%x:%x:%x", &u, &ap, &m[0], &m[1], &m[2], &m[3], &m[4], &m[5]) != 8) {
                fprintf(stderr, "bad -W rule (uid:appid:mac): %s\n", optarg);
                return 1;
            }
            rules[nRules].uid = (uid_t) u;
            rules[nRules].appid = (uint16_t) ap;
            for (int k = 0; k < 6; k++)
                rules[nRules].mac[k] = (uint8_t) m[k];
            nRules++;
            break;
        }
        case 'k': keyPath = optarg; break;
        case 's':
            if (optarg[0] != '/' || strlen(optarg) > PATH_MAX - 8) {
                fprintf(stderr, "bad -s path (absolute, at most %d characters): %s\n", PATH_MAX - 8, optarg);
                return 1;
            }
            statePath = optarg;
            break;
        case 'q': {
            char* end;
            unsigned long q = strtoul(optarg, &end, 10);
            if (*optarg < '0' || *optarg > '9' || *end != '\0' || q < 1 || q > RX_RATE_MAX) {
                fprintf(stderr, "bad -q value (1 to %u frames/s): %s\n", RX_RATE_MAX, optarg);
                return 1;
            }
            rxRate = (unsigned) q;
            rxRateSet = 1;
            break;
        }
        case 'A': {
            /* appid:mac. APPID 0 to 0xffff, each MAC byte 0 to 0xff, and the
             * MAC a GOOSE multicast address 01:0c:cd:01:xx:xx (other frames
             * never reach the check). Nothing may follow the last byte. */
            unsigned ap, m[6];
            int used = -1;
            if (nRxRules == MAX_RULES ||
                sscanf(optarg, "%x:%x:%x:%x:%x:%x:%x%n", &ap, &m[0], &m[1], &m[2], &m[3], &m[4], &m[5], &used) != 7 ||
                used < 0 || optarg[used] != '\0' || ap > 0xffff || m[0] != 0x01 || m[1] != 0x0c || m[2] != 0xcd ||
                m[3] != 0x01 || m[4] > 0xff || m[5] > 0xff) {
                fprintf(stderr, "bad -A rule (appid:mac, APPID 0 to ffff, MAC 01:0c:cd:01:xx:xx): %s\n", optarg);
                return 1;
            }
            rxRules[nRxRules].appid = (uint16_t) ap;
            for (int k = 0; k < 6; k++)
                rxRules[nRxRules].mac[k] = (uint8_t) m[k];
            nRxRules++;
            break;
        }
        case 'U': if (sscanf(optarg, "%d:%d", &dropUid, &dropGid) != 2) dropUid = dropGid = -1; break;
        default: break;
        }
    }
    if (ifName == NULL) {
        fprintf(stderr, "usage: %s -i <iface> [-d /dev/goose] [-m mode] [-g gid] [-U uid:gid] [-P prio] [-W uid:appid:mac]... "
                "[-r frames_per_s] [-R] [-H] [-k keyfile [-A appid:mac]... [-q frames_per_s] [-s statefile]]\n", argv[0]);
        return 1;
    }
    if (keyPath == NULL && (nRxRules > 0 || rxRateSet || statePath != NULL)) {
        fprintf(stderr, "-A, -q and -s need -k\n");
        return 1;
    }
    if (keyPath != NULL && dropUid >= 0) {
        fprintf(stderr, "-k cannot be used with -U (the key belongs to the uid the guard starts with)\n");
        return 1;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);

    slog2_buffer_set_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.num_buffers = 1;
    cfg.buffer_set_name = "goose_guard";
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = "goose_guard";
    cfg.buffer_config[0].num_pages = 2;
    logReady = (slog2_register(&cfg, &logBuf, 0) == 0);
    glog(SLOG2_INFO, "Demonstration only. Not for use in a real substation or any safety-related system.");

    if (keyPath != NULL) {
        /* No core file: a dump of this process would hold the key. */
        struct rlimit noCore = { 0, 0 };
        if (setrlimit(RLIMIT_CORE, &noCore) == -1) {
            glog(SLOG2_ERROR, "authentication: cannot turn off core files (%s); not starting", strerror(errno));
            return 6;
        }
        atexit(wipeKey);
        if (loadKey(keyPath) == -1)
            return 6;
        if (goose_mac_selftest() != 0 || goose_auth_key_id(authKey, auth.keyId) != 0) {
            glog(SLOG2_ERROR, "authentication: HMAC-SHA256 self-test (RFC 4231 case 2) failed; not starting");
            return 6;
        }
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = onTermSignal;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGTERM, &sa, NULL);
        sigaction(SIGINT, &sa, NULL);
        sigaction(SIGHUP, &sa, NULL);
        authOn = 1;
        auth.enabled = 1;
        int fresh = replayStoreOpen();
        if (statePath != NULL) {
            if (fresh)
                stateLoad();
            else {
                auth.stateFile = GOOSE_STATEFILE_NOT_READ;
                glog(SLOG2_INFO, "replay state file %s not read: the shared memory kept the previous guard's state",
                     statePath);
            }
            pthread_attr_t attr;
            struct sched_param low = { .sched_priority = 10 };
            pthread_t tid;
            pthread_attr_init(&attr);
            pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED);
            pthread_attr_setschedpolicy(&attr, SCHED_OTHER);
            pthread_attr_setschedparam(&attr, &low);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            int prc = pthread_create(&tid, &attr, stateWriter, NULL);
            pthread_attr_destroy(&attr);
            if (prc != 0) {
                glog(SLOG2_ERROR, "replay state file: cannot start the writer thread (%s); not starting", strerror(prc));
                return 6;
            }
        }
    }

    struct sched_param sp = { .sched_priority = prio };
    int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    if (rc != 0)
        glog(SLOG2_WARNING, "cannot set SCHED_FIFO prio %d: %s", prio, strerror(rc));
    /* QNX 8.0 keeps all process memory locked; the call documents intent. */
    if (mlockall(MCL_CURRENT | MCL_FUTURE) == -1)
        glog(SLOG2_WARNING, "mlockall failed: %s", strerror(errno));

    snprintf(stats.ifname, sizeof(stats.ifname), "%s", ifName);
    if (getMac(ifName, ifMac) == -1) {
        glog(SLOG2_ERROR, "interface %s not found", ifName);
        return 2;
    }
    bpfFd = openBpf(ifName);
    if (bpfFd == -1)
        return 2;

    dispatch_t* dpp = dispatch_create();
    resmgr_connect_funcs_t connectFuncs;
    resmgr_io_funcs_t ioFuncs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connectFuncs, _RESMGR_IO_NFUNCS, &ioFuncs);
    ioFuncs.read = ioRead;
    ioFuncs.write = ioWrite;
    ioFuncs.devctl = ioDevctl;
    ioFuncs.notify = ioNotify;
    ioFuncs.unblock = ioUnblock;
    ioFuncs.close_ocb = ioCloseOcb;

    static iofunc_funcs_t ocbFuncs = { .nfuncs = _IOFUNC_NFUNCS, .ocb_calloc = ocbCalloc, .ocb_free = ocbFree };
    static iofunc_mount_t mount = { .funcs = &ocbFuncs, .conf = IOFUNC_PC_ACL };
    static iofunc_attr_t attr;
    iofunc_attr_init(&attr, S_IFCHR | mode, NULL, NULL);
    attr.mount = &mount;
    if (devGid >= 0)
        attr.gid = (gid_t) devGid;

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = sizeof(io_write_t) + GOOSE_FRAME_MAX;
    bool fromPolicy = false;
    if (secpol_resmgr_attach(NULL, dpp, &rattr, devPath, _FTYPE_ANY, 0, &connectFuncs, &ioFuncs, &attr,
                             &fromPolicy) == -1) {
        glog(SLOG2_ERROR, "resmgr_attach %s failed: %s", devPath, strerror(errno));
        return 3;
    }
    int code = pulse_attach(dpp, MSG_FLAG_ALLOC_PULSE, 0, onBpfPulse, NULL);
    int selfCoid = message_connect(dpp, MSG_FLAG_SIDE_CHANNEL);
    if (code == -1 || selfCoid == -1) {
        glog(SLOG2_ERROR, "pulse setup failed: %s", strerror(errno));
        return 3;
    }
    SIGEV_PULSE_INIT(&bpfEvent, selfCoid, prio, code, 0);
    if (MsgRegisterEvent(&bpfEvent, bpfFd) == -1)
        glog(SLOG2_WARNING, "MsgRegisterEvent for BPF input failed: %s", strerror(errno));
    if (armBpf() == -1) {
        glog(SLOG2_ERROR, "ionotify on BPF failed: %s", strerror(errno));
        return 3;
    }

    if (dropUid >= 0) {
        if (setgid((gid_t) dropGid) == -1 || setuid((uid_t) dropUid) == -1) {
            glog(SLOG2_ERROR, "cannot switch to uid %d gid %d: %s", dropUid, dropGid, strerror(errno));
            return 4;
        }
    }
    glog(SLOG2_INFO, "serving %s for %s (MAC %02x:%02x:%02x:%02x:%02x:%02x), owner %d:%d mode %03o%s, pid %d uid %d, SCHED_FIFO %d",
         devPath, ifName, ifMac[0], ifMac[1], ifMac[2], ifMac[3], ifMac[4], ifMac[5], (int) attr.uid,
         (int) attr.gid, (unsigned) (attr.mode & 0777), fromPolicy ? " (from security policy)" : "",
         (int) getpid(), (int) getuid(), prio);
    for (int i = 0; i < nRules; i++)
        glog(SLOG2_INFO, "write rule: uid %d may send APPID 0x%04x to %02x:%02x:%02x:%02x:%02x:%02x", (int) rules[i].uid,
             rules[i].appid, rules[i].mac[0], rules[i].mac[1], rules[i].mac[2], rules[i].mac[3], rules[i].mac[4],
             rules[i].mac[5]);
    glog(SLOG2_INFO, "write rate limit %u frames/s per uid; receive replay check %s", rateLimit,
         rxCheck ? "on" : "OFF (-R)");
    if (authOn) {
        glog(SLOG2_INFO, "authentication on: HMAC-SHA256, 56-byte extension, key id %02x%02x%02x%02x",
             auth.keyId[0], auth.keyId[1], auth.keyId[2], auth.keyId[3]);
        glog(SLOG2_INFO, "receive order: frame and header checks, allowlist (%d rule(s)%s), extension, rate limit %u "
             "frames/s %s, MAC, replay check", nRxRules, nRxRules ? "" : ": any APPID", rxRate,
             nRxRules ? "per rule" : "for all frames");
        for (int i = 0; i < nRxRules; i++)
            glog(SLOG2_INFO, "receive rule: accept APPID 0x%04x to %02x:%02x:%02x:%02x:%02x:%02x", rxRules[i].appid,
                 rxRules[i].mac[0], rxRules[i].mac[1], rxRules[i].mac[2], rxRules[i].mac[3], rxRules[i].mac[4],
                 rxRules[i].mac[5]);
    }
    if (testHooks)
        glog(SLOG2_WARNING, "TEST hooks on (-H): DCMD_GOOSE_TEST_HANG accepted; not for production use");

    dispatch_context_t* ctp = dispatch_context_alloc(dpp);
    for (;;) {
        if (dispatch_block(ctp) == NULL) {
            glog(SLOG2_ERROR, "dispatch_block failed: %s", strerror(errno));
            return 5;
        }
        dispatch_handler(ctp);
    }
}
