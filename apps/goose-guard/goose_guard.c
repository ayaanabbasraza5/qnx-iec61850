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
 *     replay, except a publisher restart (stNum 1, sqNum 0, newer t). A frame
 *     whose GOOSE header cannot be parsed is dropped too. -R turns the receive
 *     check off (used to test the breaker's own check).
 *   All refusals and drops are counted in struct goose_stats. Without
 *   IEC 62351-6 authentication a forged frame with higher counters still passes.
 *
 * Usage: goose_guard -i <iface> [-d /dev/goose] [-m mode] [-g gid] [-U uid:gid] [-P prio]
 *                    [-W uid:appid:mac]... [-r frames_per_s] [-R] [-H]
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
 *   -P  SCHED_FIFO priority of the guard thread and of its BPF input pulse
 *       (default 40, the relay's and breaker's trip priority)
 * Single-threaded: one dispatch loop handles client messages and BPF input.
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
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <time.h>
#include <unistd.h>
#include <secpol/secpol.h>

#include "goose_dev.h"
#include "goose_hdr.h"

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
static struct {
    uint16_t appid; uint32_t stNum, sqNum, tal, passed, dropped; uint64_t t, lastNs; int used;
} seen[MAX_APPIDS];
static int rxCheck = 1;
static int testHooks;                /* -H: accept DCMD_GOOSE_TEST_HANG */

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

/* Receive-side check. Returns 1 to pass the frame on, 0 to drop it. */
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
    int i, freeSlot = -1;
    for (i = 0; i < MAX_APPIDS; i++) {
        if (seen[i].used && seen[i].appid == h.appid)
            break;
        if (!seen[i].used && freeSlot == -1)
            freeSlot = i;
    }
    if (i == MAX_APPIDS) {
        if (freeSlot != -1) {
            seen[freeSlot].used = 1;
            seen[freeSlot].appid = h.appid;
            seen[freeSlot].stNum = h.stNum;
            seen[freeSlot].sqNum = h.sqNum;
            seen[freeSlot].t = h.t;
            seen[freeSlot].tal = h.tal;
            seen[freeSlot].lastNs = nowNs();
            seen[freeSlot].passed = 1;
        }
        return 1;
    }
    int restart = (h.stNum == 1 && h.sqNum == 0 && h.t > seen[i].t);
    int backwards = (h.stNum < seen[i].stNum) || (h.stNum == seen[i].stNum && h.sqNum <= seen[i].sqNum);
    if (rxCheck && backwards && !restart) {
        stats.rxReplayDropped++;
        seen[i].dropped++;
        if (logThis(stats.rxReplayDropped))
            glog(SLOG2_WARNING,
                 "dropped GOOSE appId 0x%04x stNum %u sqNum %u from %02x:%02x:%02x:%02x:%02x:%02x: last passed "
                 "stNum %u sqNum %u (replay or old frame, %u dropped so far)",
                 h.appid, h.stNum, h.sqNum, frame[6], frame[7], frame[8], frame[9], frame[10], frame[11],
                 seen[i].stNum, seen[i].sqNum, stats.rxReplayDropped);
        return 0;
    }
    if (!backwards || restart) {
        seen[i].stNum = h.stNum;
        seen[i].sqNum = h.sqNum;
        seen[i].t = h.t;
    }
    seen[i].tal = h.tal;
    seen[i].lastNs = nowNs();
    seen[i].passed++;
    return 1;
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
                if (rxAccept(p + h->bh_hdrlen, h->bh_caplen))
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
    memcpy(frame + 6, ifMac, 6);
    if (write(bpfFd, frame, n) != (ssize_t) n)
        return errno ? errno : EIO;
    stats.txFrames++;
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

int
main(int argc, char** argv)
{
    const char* devPath = "/dev/goose";
    mode_t mode = 0660;
    int devGid = -1;
    int dropUid = -1, dropGid = -1;
    int prio = 40;
    int c;
    while ((c = getopt(argc, argv, "i:d:m:g:U:P:W:r:RH")) != -1) {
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
        case 'U': if (sscanf(optarg, "%d:%d", &dropUid, &dropGid) != 2) dropUid = dropGid = -1; break;
        default: break;
        }
    }
    if (ifName == NULL) {
        fprintf(stderr, "usage: %s -i <iface> [-d /dev/goose] [-m mode] [-g gid] [-U uid:gid] [-P prio] [-W uid:appid:mac]... "
                "[-r frames_per_s] [-R] [-H]\n", argv[0]);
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
