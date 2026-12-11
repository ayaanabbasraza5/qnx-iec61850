/*
 * goose_hdr.h - minimal, bounds-checked parser for the fields of a GOOSE frame
 * that goose_guard needs: destination MAC, APPID, and from the PDU the header
 * time t, stNum and sqNum. Plain C, no QNX calls, so it is also built and
 * tested on the Linux host (tests/test_goose_hdr.c).
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef GOOSE_HDR_H
#define GOOSE_HDR_H

#include <stddef.h>
#include <stdint.h>

struct goose_hdr {
    uint8_t  dst[6];
    uint16_t appid;
    uint64_t t;        /* header time t as 8 raw bytes, big-endian (seconds, fraction, quality) */
    uint32_t stNum;
    uint32_t sqNum;
    uint32_t tal;      /* timeAllowedToLive in ms, 0 if the frame has none */
};

/* Parse frame b[0..n). Returns 0 and fills h on success, -1 if the frame is
 * not GOOSE or any length field points outside the frame or the APDU. */
int goose_hdr_parse(const uint8_t* b, size_t n, struct goose_hdr* h);

/* APPID and destination MAC only (for the write-side allowlist). */
int goose_hdr_addr(const uint8_t* b, size_t n, uint16_t* appid, const uint8_t** dst);

#endif
