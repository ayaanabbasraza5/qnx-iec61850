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

/* Replay rule of goose_guard. last* are the stNum, sqNum and header time t of
 * the last frame passed on for this APPID; h is the new frame. Returns 1 if
 * the frame is new (higher stNum, or same stNum and higher sqNum, or a
 * publisher restart), 0 if it is old.
 *   authenticated == 0 (no -k): a restart is stNum 1, sqNum 0 and a newer t.
 *   authenticated == 1 (-k, t is covered by the MAC): any newer t is a new
 *   publisher state, and a t older than lastT makes the frame old whatever
 *   its counters (an old signed frame after a publisher restart). */
int goose_replay_is_new(uint32_t lastSt, uint32_t lastSq, uint64_t lastT, const struct goose_hdr* h,
                        int authenticated);

#endif
