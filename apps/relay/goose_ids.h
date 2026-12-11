/*
 * goose_ids.h - identifiers shared by the relay (publisher) and the breaker
 * (subscriber).
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef GOOSE_IDS_H
#define GOOSE_IDS_H

#define TRIP_GO_CB_REF    "QNXRelayA/LLN0$GO$gcbTrip"
#define TRIP_DATA_SET_REF "QNXRelayA/LLN0$dsTrip"
#define TRIP_GO_ID        "QNXRelayA_Trip"
#define TRIP_APP_ID       0x3001
#define TRIP_CONF_REV     1
#define TRIP_VLAN_PRIO    4
static const unsigned char TRIP_DST_MAC[6] = { 0x01, 0x0c, 0xcd, 0x01, 0x00, 0x30 };

/* Data set of the trip message:
 *   [0] BOOLEAN  trip         PTOC1.Op.general
 *   [1] INT32    tripCount    number of trips since the relay started
 *   [2] FLOAT32  current      phase current (A) seen at the last state change
 *   [3] UTCTIME  changeTime   time of the last state change */
#define TRIP_DS_SIZE 4

#endif
