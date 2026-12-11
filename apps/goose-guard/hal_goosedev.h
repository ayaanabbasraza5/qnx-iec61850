/*
 * hal_goosedev.h - extra calls of the /dev/goose Ethernet HAL (hal_goosedev.c)
 * beyond libiec61850's hal_ethernet.h.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef HAL_GOOSEDEV_H
#define HAL_GOOSEDEV_H

#include "hal_ethernet.h"

/* Wait up to timeoutMs for a frame on a receive socket. Returns > 0 if one is
 * ready, 0 on timeout or after reopening a lost device, -1 on a bad socket. */
int goosedev_wait_readable(EthernetSocket s, int timeoutMs);

/* How many times any socket of this process reopened /dev/goose. */
unsigned goosedev_reopen_count(void);

#endif
