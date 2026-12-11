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
 *   - devctl(): DCMD_GOOSE_GET_MAC, DCMD_GOOSE_GET_STATS (goose_dev.h).
 * Clients never get the BPF descriptor, so they cannot send other frame types,
 * change the BPF filter or pick another interface.
 *
 * Usage: goose_guard -i <iface> [-d /dev/goose] [-m mode] [-g gid] [-U uid:gid] [-P prio]
 *   -m  permissions of /dev/goose (octal, default 0660)
 *   -g  group of /dev/goose (default: the guard's group)
 *   On a system with a security policy, a mount_point rule for /dev/goose in
 *   the policy sets owner, permissions and ACL instead (secpol_resmgr_attach).
 *   -U  switch to this uid:gid after BPF is open and /dev/goose is attached
 *       (for systems without a security policy; with secpol, start the guard
 *       as non-root instead and give it the abilities in the policy)
 *   -P  SCHED_FIFO priority of the guard thread and of its BPF input pulse
 *       (default 40, the relay's and breaker's trip priority)
 * Single-threaded: one dispatch loop handles client messages and BPF input.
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
#include <unistd.h>
#include <secpol/secpol.h>

#include "goose_dev.h"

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
} goose_ocb_t;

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
                deliver(p + h->bh_hdrlen, h->bh_caplen);
            }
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
    if (o) {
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
    while ((c = getopt(argc, argv, "i:d:m:g:U:P:")) != -1) {
        switch (c) {
        case 'i': ifName = optarg; break;
        case 'd': devPath = optarg; break;
        case 'm': mode = (mode_t) strtoul(optarg, NULL, 8); break;
        case 'g': devGid = atoi(optarg); break;
        case 'P': prio = atoi(optarg); break;
        case 'U': if (sscanf(optarg, "%d:%d", &dropUid, &dropGid) != 2) dropUid = dropGid = -1; break;
        default: break;
        }
    }
    if (ifName == NULL) {
        fprintf(stderr, "usage: %s -i <iface> [-d /dev/goose] [-m mode] [-g gid] [-U uid:gid] [-P prio]\n", argv[0]);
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
    dispatch_context_t* ctp = dispatch_context_alloc(dpp);
    for (;;) {
        if (dispatch_block(ctp) == NULL) {
            glog(SLOG2_ERROR, "dispatch_block failed: %s", strerror(errno));
            return 5;
        }
        dispatch_handler(ctp);
    }
}
