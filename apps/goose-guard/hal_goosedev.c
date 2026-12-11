/*
 * hal_goosedev.c - libiec61850 Ethernet HAL (hal_ethernet.h) on top of the
 * /dev/goose resource manager (goose_guard) instead of BPF.
 *
 * Linked into a program before libhal.a, it replaces the library's BSD BPF
 * Ethernet layer. The "interface" name the library passes in is the path of
 * the device, e.g. GoosePublisher_create(&cp, "/dev/goose").
 * The program then needs no access to /dev/bpf at all.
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

#include "hal_ethernet.h"
#include "goose_dev.h"

struct sEthernetSocket {
    int fd;
};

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
    int fd = open(interfaceId, (destAddress ? O_WRONLY : O_RDONLY) | O_NONBLOCK);
    if (fd == -1)
        return NULL;
    EthernetSocket s = malloc(sizeof(*s));
    if (s == NULL) {
        close(fd);
        return NULL;
    }
    s->fd = fd;
    return s;
}

void
Ethernet_destroySocket(EthernetSocket ethSocket)
{
    if (ethSocket) {
        close(ethSocket->fd);
        free(ethSocket);
    }
}

void
Ethernet_sendPacket(EthernetSocket ethSocket, uint8_t* buffer, int packetSize)
{
    if (ethSocket)
        (void) write(ethSocket->fd, buffer, (size_t) packetSize);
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
    ssize_t n = read(ethSocket->fd, buffer, (size_t) bufferSize);
    return n > 0 ? (int) n : 0;
}

bool
Ethernet_isSupported(void)
{
    return true;
}
