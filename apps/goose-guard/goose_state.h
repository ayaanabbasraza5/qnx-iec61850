/*
 * goose_state.h - file format of goose_guard's saved replay state (-s, with
 * the optional GOOSE authentication -k; docs/GOOSE_AUTH.md section 5.5).
 * Plain C, no QNX calls, so it is also built and tested on the Linux host
 * (tests/test_goose_state.c).
 *
 * The file has a fixed length of GOOSE_STATE_LEN bytes, all big-endian:
 *   magic "GGRS" (4) | version 1 (4) | count (4)
 *   GOOSE_STATE_MAX entries of 18 bytes: APPID (2), stNum (4), sqNum (4), t (8)
 *     (the first `count` are used, the rest are zero)
 *   HMAC-SHA256 (32) with the guard's key over all bytes before it.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef GOOSE_STATE_H
#define GOOSE_STATE_H

#include <stddef.h>
#include <stdint.h>

#include "goose_mac.h"

#define GOOSE_STATE_MAGIC     0x47475253u   /* "GGRS" */
#define GOOSE_STATE_VERSION   1u
#define GOOSE_STATE_MAX       32
#define GOOSE_STATE_ENTRY_LEN 18
#define GOOSE_STATE_HEAD_LEN  12
#define GOOSE_STATE_LEN       (GOOSE_STATE_HEAD_LEN + GOOSE_STATE_MAX * GOOSE_STATE_ENTRY_LEN + GOOSE_MAC_LEN)

struct goose_state_entry {
    uint16_t appid;
    uint32_t stNum;
    uint32_t sqNum;
    uint64_t t;        /* GOOSE header time t, 8 raw bytes as in goose_hdr.h */
};

enum goose_state_result {
    GOOSE_STATE_OK = 0,
    GOOSE_STATE_BAD_SIZE,      /* not GOOSE_STATE_LEN bytes */
    GOOSE_STATE_BAD_MAC,       /* HMAC does not match: changed, or another key */
    GOOSE_STATE_BAD_FORMAT,    /* magic, version or count wrong (MAC was right) */
    GOOSE_STATE_ERROR          /* HMAC could not be computed, or bad arguments */
};

/* Write n entries (n <= GOOSE_STATE_MAX) into out. Returns GOOSE_STATE_OK or GOOSE_STATE_ERROR. */
enum goose_state_result goose_state_encode(const uint8_t key[GOOSE_KEY_LEN], const struct goose_state_entry* e,
                                           unsigned n, uint8_t out[GOOSE_STATE_LEN]);

/* Check in[0..len) and read its entries into e[GOOSE_STATE_MAX] and *n. The
 * MAC is checked before any other field is used. On any result other than
 * GOOSE_STATE_OK, *n is 0. */
enum goose_state_result goose_state_decode(const uint8_t key[GOOSE_KEY_LEN], const uint8_t* in, size_t len,
                                           struct goose_state_entry e[GOOSE_STATE_MAX], unsigned* n);

const char* goose_state_result_text(enum goose_state_result r);

#endif
