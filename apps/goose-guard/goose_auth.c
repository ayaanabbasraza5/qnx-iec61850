/*
 * goose_auth.c - see goose_auth.h and docs/GOOSE_AUTH.md section 5.1.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "goose_auth.h"

#include <string.h>

static const uint8_t extHead[GOOSE_AUTH_HEAD_LEN] = {
    0x30, 0x36,                         /* SEQUENCE, 54 bytes */
    0xa4, 0x34,                         /* [4], 52 bytes */
    0x80, 0x01, 0x01,                   /* version 1 */
    0x81, 0x04, 0x00, 0x00, 0x00, 0x00, /* TimeOfCurrentKey 0 (no key management) */
    0x82, 0x01, 0x00,                   /* TimeToNextKey 0 */
    0x84, 0x04, 0x00, 0x00, 0x00, 0x01, /* KeyID 1 */
    0x85, 0x20                          /* MAC value, 32 bytes */
};

uint16_t
goose_auth_crc16(const uint8_t* p, size_t n)
{
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < n; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++)
            crc = (crc & 1) ? (uint16_t) ((crc >> 1) ^ 0x8408) : (uint16_t) (crc >> 1);
    }
    return (uint16_t) (crc ^ 0xFFFF);
}

/* Offset e of the EtherType 88 b8 (12, or 16 after an 802.1Q tag), or 0. */
static size_t
etherTypeOffset(const uint8_t* f, size_t n)
{
    size_t e = 12;
    if (n < 14)
        return 0;
    if (f[12] == 0x81 && f[13] == 0x00) {
        if (n < 18)
            return 0;
        e = 16;
    }
    return (f[e] == 0x88 && f[e + 1] == 0xb8) ? e : 0;
}

/* Fixed header: e, a and L, with n >= a + 8, L >= 8 and a + L <= n. */
static int
header(const uint8_t* f, size_t n, size_t* e, size_t* a, size_t* L)
{
    *e = etherTypeOffset(f, n);
    if (*e == 0)
        return -1;
    *a = *e + 2;
    if (n < *a + 8)
        return -1;
    *L = (size_t) (f[*a + 2] << 8 | f[*a + 3]);
    if (*L < 8 || *a + *L > n)
        return -1;
    return 0;
}

enum goose_auth_result
goose_auth_seal(uint8_t* f, size_t* n, size_t max, const uint8_t key[GOOSE_KEY_LEN])
{
    size_t e, a, L;
    if (header(f, *n, &e, &a, &L) == -1)
        return GOOSE_AUTH_MALFORMED;
    if (f[a + 5] != 0 || f[a + 6] != 0 || f[a + 7] != 0)
        return GOOSE_AUTH_NOT_PLAIN;
    size_t plain = a + L;               /* drop Ethernet padding after the APDU */
    if (plain + GOOSE_AUTH_EXT_LEN > max)
        return GOOSE_AUTH_TOO_LONG;
    uint8_t r1 = f[a + 5], r2a = f[a + 6], r2b = f[a + 7];
    f[a + 5] = GOOSE_AUTH_EXT_LEN;
    uint16_t crc = goose_auth_crc16(f + e, 8);
    f[a + 6] = (uint8_t) (crc >> 8);
    f[a + 7] = (uint8_t) crc;
    uint8_t save[GOOSE_AUTH_EXT_LEN];   /* restore on failure: f unchanged */
    size_t keep = *n > plain ? *n - plain : 0;
    if (keep > sizeof(save))
        keep = sizeof(save);
    memcpy(save, f + plain, keep);
    memcpy(f + plain, extHead, GOOSE_AUTH_HEAD_LEN);
    if (goose_mac(key, f + e, plain + GOOSE_AUTH_HEAD_LEN - e, f + plain + GOOSE_AUTH_HEAD_LEN) == -1) {
        memcpy(f + plain, save, keep);
        f[a + 5] = r1;
        f[a + 6] = r2a;
        f[a + 7] = r2b;
        return GOOSE_AUTH_BAD_MAC;
    }
    *n = plain + GOOSE_AUTH_EXT_LEN;
    return GOOSE_AUTH_OK;
}

enum goose_auth_result
goose_auth_check(const uint8_t* f, size_t n)
{
    size_t e, a, L;
    if (header(f, n, &e, &a, &L) == -1)
        return GOOSE_AUTH_MALFORMED;
    uint8_t x = f[a + 5];
    if (x == 0)
        return GOOSE_AUTH_NO_EXT;
    uint16_t crc = goose_auth_crc16(f + e, 8);
    if (f[a + 6] != (uint8_t) (crc >> 8) || f[a + 7] != (uint8_t) crc)
        return GOOSE_AUTH_BAD_EXT;
    if (x != GOOSE_AUTH_EXT_LEN || a + L + GOOSE_AUTH_EXT_LEN > n)
        return GOOSE_AUTH_BAD_EXT;
    if (memcmp(f + a + L, extHead, GOOSE_AUTH_HEAD_LEN) != 0)
        return GOOSE_AUTH_BAD_EXT;
    return GOOSE_AUTH_OK;
}

enum goose_auth_result
goose_auth_verify(const uint8_t* f, size_t n, const uint8_t key[GOOSE_KEY_LEN])
{
    enum goose_auth_result r = goose_auth_check(f, n);
    if (r != GOOSE_AUTH_OK)
        return r;
    size_t e = etherTypeOffset(f, n), a = e + 2;
    size_t L = (size_t) (f[a + 2] << 8 | f[a + 3]);
    size_t signedEnd = a + L + GOOSE_AUTH_HEAD_LEN;
    uint8_t mac[GOOSE_MAC_LEN];
    if (goose_mac(key, f + e, signedEnd - e, mac) == -1)
        return GOOSE_AUTH_BAD_MAC;
    int same = goose_mac_equal(mac, f + signedEnd, GOOSE_MAC_LEN);
    goose_mac_wipe(mac, sizeof(mac));
    return same ? GOOSE_AUTH_OK : GOOSE_AUTH_BAD_MAC;
}

void
goose_auth_strip(uint8_t* f, size_t* n)
{
    size_t e = etherTypeOffset(f, *n), a = e + 2;
    size_t L = (size_t) (f[a + 2] << 8 | f[a + 3]);
    f[a + 5] = 0;
    f[a + 6] = 0;
    f[a + 7] = 0;
    *n = a + L;
}

enum goose_auth_result
goose_auth_open(uint8_t* f, size_t* n, const uint8_t key[GOOSE_KEY_LEN])
{
    enum goose_auth_result r = goose_auth_verify(f, *n, key);
    if (r == GOOSE_AUTH_OK)
        goose_auth_strip(f, n);
    return r;
}

int
goose_auth_key_id(const uint8_t key[GOOSE_KEY_LEN], uint8_t id[4])
{
    static const char label[] = "goose_guard key id v1";
    uint8_t mac[GOOSE_MAC_LEN];
    if (goose_mac(key, (const uint8_t*) label, sizeof(label) - 1, mac) == -1)
        return -1;
    memcpy(id, mac, 4);
    goose_mac_wipe(mac, sizeof(mac));
    return 0;
}

const char*
goose_auth_result_text(enum goose_auth_result r)
{
    switch (r) {
    case GOOSE_AUTH_OK: return "authenticated";
    case GOOSE_AUTH_MALFORMED: return "GOOSE header cannot be read";
    case GOOSE_AUTH_NO_EXT: return "no authentication extension";
    case GOOSE_AUTH_BAD_EXT: return "authentication extension malformed (CRC, length or layout)";
    case GOOSE_AUTH_BAD_MAC: return "MAC does not match";
    case GOOSE_AUTH_NOT_PLAIN: return "Reserved fields not zero";
    case GOOSE_AUTH_TOO_LONG: return "too long for the extension";
    }
    return "unknown";
}
