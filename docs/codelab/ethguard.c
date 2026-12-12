/*
 * ethguard.c - teaching version of goose_guard (codelab, QNX 8.0).
 *
 * A single-threaded resource manager that:
 *   - opens /dev/bpf once, bound to one network interface, at start-up;
 *   - serves /dev/ethguard (write only);
 *   - passes a write() to the wire only if it is one GOOSE frame
 *     (EtherType 0x88B8, plain or in an 802.1Q tag) to a GOOSE multicast
 *     address 01:0c:cd:01:00:00 to 01:0c:cd:01:01:ff; anything else gets EINVAL;
 *   - writes its own MAC address as the source, so a client cannot fake it.
 *
 * Owner, mode and ACL of /dev/ethguard come from the security policy
 * (secpol_resmgr_attach and a mount_point rule), not from this code.
 *
 * The real program (apps/goose-guard/goose_guard.c in the repository) also
 * receives frames, checks for replays, rate-limits, can sign frames and runs
 * at SCHED_FIFO. This version keeps only what the codelab teaches.
 *
 * Build: qcc -Vgcc_ntox86_64 -Wall -Wextra -o ethguard ethguard.c -lsocket -lsecpol
 * Run:   on -T ethguard_t -u 1201:1200 /data/codelab/ethguard vtnet1
 *
 * Demonstration only. Not for use in a real substation or any safety-related system.
 */
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/bpf.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <secpol/secpol.h>

#define FRAME_MAX 1518

static int bpfFd = -1;
static uint8_t ifMac[6];

/* Find the MAC address of interface `name`. Returns 0 on success. */
static int
getMac(const char* name, uint8_t* mac)
{
    struct ifaddrs* ifs;
    int rc = -1;
    if (getifaddrs(&ifs) == -1)
        return -1;
    for (struct ifaddrs* i = ifs; i; i = i->ifa_next) {
        if (i->ifa_addr && i->ifa_addr->sa_family == AF_LINK && strcmp(i->ifa_name, name) == 0) {
            const struct sockaddr_dl* dl = (const struct sockaddr_dl*) i->ifa_addr;
            if (dl->sdl_alen == 6) {
                memcpy(mac, LLADDR(dl), 6);
                rc = 0;
            }
        }
    }
    freeifaddrs(ifs);
    return rc;
}

/* Open /dev/bpf and bind it to interface `name` (for sending only). */
static int
openBpf(const char* name)
{
    int fd = open("/dev/bpf", O_RDWR);
    if (fd == -1) {
        perror("ethguard: open /dev/bpf");
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, name, sizeof(ifr.ifr_name) - 1);
    u_int one = 1;
    /* BIOCSHDRCMPLT: we write the whole Ethernet header ourselves. */
    if (ioctl(fd, BIOCSETIF, &ifr) == -1 || ioctl(fd, BIOCSHDRCMPLT, &one) == -1) {
        perror("ethguard: BPF setup");
        close(fd);
        return -1;
    }
    return fd;
}

/* Is b[0..n) one GOOSE frame to a GOOSE multicast address? */
static bool
isGooseFrame(const uint8_t* b, size_t n)
{
    static const uint8_t prefix[4] = { 0x01, 0x0c, 0xcd, 0x01 };
    if (n < 26 || n > FRAME_MAX)
        return false;
    if (memcmp(b, prefix, 4) != 0 || b[4] > 0x01)
        return false;
    uint16_t et = (uint16_t) (b[12] << 8 | b[13]);
    if (et == 0x88B8)
        return true;
    return et == 0x8100 && b[16] == 0x88 && b[17] == 0xB8;   /* 802.1Q tagged */
}

/* write() handler: the only place a client's bytes can reach the wire. */
static int
ioWrite(resmgr_context_t* ctp, io_write_t* msg, RESMGR_OCB_T* ocb)
{
    uint8_t frame[FRAME_MAX];
    int status = iofunc_write_verify(ctp, msg, ocb, NULL);   /* opened for writing? */
    if (status != EOK)
        return status;
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE)
        return ENOSYS;
    size_t n = _IO_WRITE_GET_NBYTES(msg);
    if (n > sizeof(frame) || resmgr_msgget(ctp, frame, n, sizeof(msg->i)) != (ssize_t) n)
        return EINVAL;
    if (!isGooseFrame(frame, n)) {
        fprintf(stderr, "ethguard: refused a %zu-byte write from pid %d: not a GOOSE frame\n", n,
                ctp->info.pid);
        return EINVAL;
    }
    memcpy(frame + 6, ifMac, 6);   /* our source address, whatever the client wrote */
    if (write(bpfFd, frame, n) != (ssize_t) n)
        return errno ? errno : EIO;
    _IO_SET_WRITE_NBYTES(ctp, (long) n);
    return EOK;
}

int
main(int argc, char** argv)
{
    const char* ifName = argc > 1 ? argv[1] : "vtnet1";
    printf("ethguard: Demonstration only. Not for use in a real substation or any safety-related system.\n");

    if (getMac(ifName, ifMac) != 0) {
        fprintf(stderr, "ethguard: interface %s not found\n", ifName);
        return 2;
    }
    bpfFd = openBpf(ifName);   /* the policy lets only our uid and type do this */
    if (bpfFd == -1)
        return 2;

    dispatch_t* dpp = dispatch_create();
    if (!dpp) {
        perror("ethguard: dispatch_create");
        return 3;
    }
    resmgr_connect_funcs_t connectFuncs;
    resmgr_io_funcs_t ioFuncs;
    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &connectFuncs, _RESMGR_IO_NFUNCS, &ioFuncs);
    ioFuncs.write = ioWrite;   /* read() keeps the default handler: nothing to read */

    static iofunc_mount_t mount = { .conf = IOFUNC_PC_ACL };   /* honour the ACL from the policy */
    static iofunc_attr_t attr;
    iofunc_attr_init(&attr, S_IFCHR | 0600, NULL, NULL);
    attr.mount = &mount;

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof(rattr));
    rattr.nparts_max = 1;
    rattr.msg_max_size = sizeof(io_write_t) + FRAME_MAX;

    /* secpol_resmgr_attach: if the policy has a mount_point rule for this
     * path, the owner, mode and ACL come from that rule. */
    bool fromPolicy = false;
    if (secpol_resmgr_attach(NULL, dpp, &rattr, "/dev/ethguard", _FTYPE_ANY, 0, &connectFuncs, &ioFuncs,
                             &attr, &fromPolicy) == -1) {
        perror("ethguard: secpol_resmgr_attach /dev/ethguard");
        return 3;
    }
    printf("ethguard: serving /dev/ethguard for %s, owner %d:%d mode %03o (%s)\n", ifName, (int) attr.uid,
           (int) attr.gid, (unsigned) (attr.mode & 0777), fromPolicy ? "from the policy" : "default");
    fflush(stdout);

    dispatch_context_t* ctp = dispatch_context_alloc(dpp);
    for (;;) {
        if (dispatch_block(ctp) == NULL) {
            perror("ethguard: dispatch_block");
            return 4;
        }
        dispatch_handler(ctp);
    }
}
