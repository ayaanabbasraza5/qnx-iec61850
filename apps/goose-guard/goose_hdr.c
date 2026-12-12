/*
 * goose_hdr.c - see goose_hdr.h.
 *
 * Frame layout (IEC 61850-8-1): dst(6) src(6) [0x8100 TCI(2)] 0x88B8
 * APPID(2) Length(2) Reserved1(2) Reserved2(2) goosePdu (tag 0x61, BER length)
 * with context tags 0x80 gocbRef, 0x81 timeAllowedToLive, 0x82 datSet,
 * 0x83 goID, 0x84 t, 0x85 stNum, 0x86 sqNum, ... The Length field counts from
 * APPID to the end of the APDU; the frame may be longer (padding).
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "goose_hdr.h"

#include <string.h>

/* Read a BER length at p (avail bytes left). Short form, or long form with
 * 1 or 2 length bytes. Returns the number of bytes used, or 0 on error. */
static size_t
berLen(const uint8_t* p, size_t avail, size_t* len)
{
    if (avail < 1)
        return 0;
    if (p[0] < 0x80) {
        *len = p[0];
        return 1;
    }
    size_t k = p[0] & 0x7f;
    if (k < 1 || k > 2 || avail < 1 + k)
        return 0;
    *len = (k == 1) ? p[1] : ((size_t) p[1] << 8 | p[2]);
    return 1 + k;
}

/* Offset of the APPID field, or 0 if this is not a GOOSE frame. */
static size_t
appidOffset(const uint8_t* b, size_t n)
{
    if (n < 14)
        return 0;
    size_t off = 12;
    if (b[12] == 0x81 && b[13] == 0x00) {
        if (n < 18)
            return 0;
        off = 16;
    }
    if (b[off] != 0x88 || b[off + 1] != 0xB8)
        return 0;
    return off + 2;
}

int
goose_hdr_addr(const uint8_t* b, size_t n, uint16_t* appid, const uint8_t** dst)
{
    size_t a = appidOffset(b, n);
    if (a == 0 || n < a + 8)
        return -1;
    *appid = (uint16_t) (b[a] << 8 | b[a + 1]);
    *dst = b;
    return 0;
}

static int
uintValue(const uint8_t* p, size_t len, uint32_t* v)
{
    if (len < 1 || len > 5 || (len == 5 && p[0] != 0))
        return -1;
    uint32_t x = 0;
    for (size_t i = 0; i < len; i++)
        x = (x << 8) | p[i];
    *v = x;
    return 0;
}

int
goose_hdr_parse(const uint8_t* b, size_t n, struct goose_hdr* h)
{
    size_t a = appidOffset(b, n);
    if (a == 0 || n < a + 8)
        return -1;
    size_t apduLen = (size_t) (b[a + 2] << 8 | b[a + 3]);
    if (apduLen < 8 || apduLen > n - a)
        return -1;
    const uint8_t* p = b + a + 8;
    const uint8_t* end = b + a + apduLen;

    if (p >= end || *p != 0x61)
        return -1;
    p++;
    size_t pduLen, used = berLen(p, (size_t) (end - p), &pduLen);
    if (used == 0)
        return -1;
    p += used;
    if (pduLen > (size_t) (end - p))
        return -1;
    end = p + pduLen;

    int have = 0;
    h->tal = 0;
    while (p < end) {
        uint8_t tag = *p++;
        size_t len;
        used = berLen(p, (size_t) (end - p), &len);
        if (used == 0)
            return -1;
        p += used;
        if (len > (size_t) (end - p))
            return -1;
        if (tag == 0x84) {
            if (len != 8)
                return -1;
            uint64_t t = 0;
            for (int i = 0; i < 8; i++)
                t = (t << 8) | p[i];
            h->t = t;
            have |= 1;
        }
        else if (tag == 0x81) {
            if (uintValue(p, len, &h->tal) == -1)
                return -1;
        }
        else if (tag == 0x85) {
            if (uintValue(p, len, &h->stNum) == -1)
                return -1;
            have |= 2;
        }
        else if (tag == 0x86) {
            if (uintValue(p, len, &h->sqNum) == -1)
                return -1;
            have |= 4;
        }
        p += len;
    }
    if (have != 7)
        return -1;
    memcpy(h->dst, b, 6);
    h->appid = (uint16_t) (b[a] << 8 | b[a + 1]);
    return 0;
}

int
goose_replay_is_new(uint32_t lastSt, uint32_t lastSq, uint64_t lastT, const struct goose_hdr* h, int authenticated)
{
    if (authenticated && h->t < lastT)
        return 0;
    int restart = h->t > lastT && (authenticated || (h->stNum == 1 && h->sqNum == 0));
    int forward = h->stNum > lastSt || (h->stNum == lastSt && h->sqNum > lastSq);
    return forward || restart;
}
