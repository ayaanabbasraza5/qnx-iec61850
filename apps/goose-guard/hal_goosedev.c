/*
 * hal_goosedev.c - libiec61850 Ethernet HAL (hal_ethernet.h) on top of the
 * /dev/goose resource manager (goose_guard) instead of BPF.
 *
 * Linked into a program before libhal.a, it replaces the library's BSD BPF
 * Ethernet layer. The "interface" name the library passes in is the path of
 * the device, e.g. GoosePublisher_create(&cp, "/dev/goose").
 * The program then needs no access to /dev/bpf at all.
 *
 * Guard restarts: when goose_guard dies, the kernel breaks the connection and
 * read()/write()/poll() on the old descriptor fail. The socket then reopens
 * the device by path (on the next send, read or wait), so the relay and the
 * breaker keep working after slm restarts the guard. goosedev_reopen_count()
 * lets the program log it. A frame sent while the guard is down is lost.
 *
 * Hung guard: each write() and read() to the guard has a kernel timeout
 * (TimerTimeout, GOOSEDEV_TIMEOUT_MS, send and reply). If the guard received
 * the message but does not reply, the timeout makes the kernel send the guard
 * an unblock pulse; server-monitor sees that it is not handled and kills the
 * guard, and the call then fails like any lost connection. If the guard does
 * not even receive the message in time, the call fails with ETIMEDOUT and the
 * frame is lost; the relay's repeats carry the state again. poll() has no
 * such timeout of its own.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <devctl.h>
#include <stdint.h>
#include <time.h>
#include <sys/neutrino.h>

#include "hal_ethernet.h"
#include "goose_dev.h"
#include "hal_goosedev.h"

struct sEthernetSocket {
    int  fd;            /* -1 while the device is gone */
    int  oflags;
    char path[64];
};

static volatile unsigned reopenCount;

/* Kernel timeout for one message to the guard (configured, not measured). */
#define GOOSEDEV_TIMEOUT_MS 200

static void
armTimeout(void)
{
    uint64_t ns = (uint64_t) GOOSEDEV_TIMEOUT_MS * 1000000u;
    (void) TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &ns, NULL);
}

unsigned
goosedev_reopen_count(void)
{
    return reopenCount;
}

/* Errors that mean the connection to the guard is gone (not EINVAL or EAGAIN,
 * which the guard returns for a refused frame or a full queue). */
static bool
connectionLost(int err)
{
    return err == EBADF || err == ESRCH || err == ENXIO || err == ENODEV || err == EPIPE || err == ENOTCONN;
}

static bool
reopen(EthernetSocket s)
{
    if (s->fd != -1)
        close(s->fd);
    s->fd = open(s->path, s->oflags);
    if (s->fd == -1)
        return false;
    reopenCount++;
    return true;
}

int
goosedev_wait_readable(EthernetSocket s, int timeoutMs)
{
    if (s == NULL)
        return -1;
    if (s->fd == -1 && !reopen(s)) {
        usleep((useconds_t) timeoutMs * 1000u);
        return 0;
    }
    struct pollfd p = { .fd = s->fd, .events = POLLIN, .revents = 0 };
    int n = poll(&p, 1, timeoutMs);
    if (n == -1) {
        if (connectionLost(errno))
            reopen(s);
        return 0;
    }
    if (n > 0 && (p.revents & (POLLERR | POLLHUP | POLLNVAL))) {
        reopen(s);
        return 0;
    }
    return n;
}

struct sEthernetHandleSet {
    struct pollfd* fds;
    int n;
};

EthernetHandleSet
EthernetHandleSet_new(void)
{
    return calloc(1, sizeof(struct sEthernetHandleSet));
}

void
EthernetHandleSet_addSocket(EthernetHandleSet self, const EthernetSocket sock)
{
    if (self == NULL || sock == NULL)
        return;
    struct pollfd* f = realloc(self->fds, (size_t) (self->n + 1) * sizeof(*f));
    if (f == NULL)
        return;
    self->fds = f;
    self->fds[self->n].fd = sock->fd;
    self->fds[self->n].events = POLLIN;
    self->fds[self->n].revents = 0;
    self->n++;
}

void
EthernetHandleSet_removeSocket(EthernetHandleSet self, const EthernetSocket sock)
{
    if (self == NULL || sock == NULL)
        return;
    for (int i = 0; i < self->n; i++) {
        if (self->fds[i].fd == sock->fd) {
            self->fds[i] = self->fds[self->n - 1];
            self->n--;
            return;
        }
    }
}

int
EthernetHandleSet_waitReady(EthernetHandleSet self, unsigned int timeoutMs)
{
    if (self == NULL || self->n == 0)
        return -1;
    return poll(self->fds, (nfds_t) self->n, (int) timeoutMs);
}

void
EthernetHandleSet_destroy(EthernetHandleSet self)
{
    if (self) {
        free(self->fds);
        free(self);
    }
}

void
Ethernet_getInterfaceMACAddress(const char* interfaceId, uint8_t* addr)
{
    struct goose_mac mac;
    memset(addr, 0, 6);
    /* Only a publisher needs the MAC, so ask with write access. */
    int fd = open(interfaceId, O_WRONLY);
    if (fd == -1)
        return;
    if (devctl(fd, DCMD_GOOSE_GET_MAC, &mac, sizeof(mac), NULL) == EOK)
        memcpy(addr, mac.addr, 6);
    close(fd);
}

EthernetSocket
Ethernet_createSocket(const char* interfaceId, uint8_t* destAddress)
{
    /* The library passes a destination address for a publisher and NULL for
     * a receiver, so each side asks only for the access it uses. */
    int oflags = (destAddress ? O_WRONLY : O_RDONLY) | O_NONBLOCK;
    if (strlen(interfaceId) >= sizeof(((struct sEthernetSocket*) 0)->path))
        return NULL;
    int fd = open(interfaceId, oflags);
    if (fd == -1)
        return NULL;
    EthernetSocket s = malloc(sizeof(*s));
    if (s == NULL) {
        close(fd);
        return NULL;
    }
    s->fd = fd;
    s->oflags = oflags;
    strcpy(s->path, interfaceId);
    return s;
}

void
Ethernet_destroySocket(EthernetSocket ethSocket)
{
    if (ethSocket) {
        if (ethSocket->fd != -1)
            close(ethSocket->fd);
        free(ethSocket);
    }
}

void
Ethernet_sendPacket(EthernetSocket ethSocket, uint8_t* buffer, int packetSize)
{
    if (ethSocket == NULL)
        return;
    if (ethSocket->fd == -1 && !reopen(ethSocket))
        return;
    armTimeout();
    if (write(ethSocket->fd, buffer, (size_t) packetSize) == -1 && connectionLost(errno)) {
        /* The guard was restarted: reopen and send this frame once more. */
        if (reopen(ethSocket)) {
            armTimeout();
            (void) write(ethSocket->fd, buffer, (size_t) packetSize);
        }
    }
}

/* The guard delivers GOOSE frames only, so mode, multicast address and
 * EtherType filter need no work here. */
void
Ethernet_setMode(EthernetSocket ethSocket, EthernetSocketMode mode)
{
    (void) ethSocket;
    (void) mode;
}

void
Ethernet_addMulticastAddress(EthernetSocket ethSocket, const uint8_t* multicastAddress)
{
    (void) ethSocket;
    (void) multicastAddress;
}

void
Ethernet_setProtocolFilter(EthernetSocket ethSocket, uint16_t etherType)
{
    (void) ethSocket;
    (void) etherType;
}

int
Ethernet_receivePacket(EthernetSocket ethSocket, uint8_t* buffer, int bufferSize)
{
    if (ethSocket == NULL)
        return 0;
    if (ethSocket->fd == -1 && !reopen(ethSocket))
        return 0;
    armTimeout();
    ssize_t n = read(ethSocket->fd, buffer, (size_t) bufferSize);
    if (n == -1 && connectionLost(errno))
        reopen(ethSocket);
    return n > 0 ? (int) n : 0;
}

bool
Ethernet_isSupported(void)
{
    return true;
}
