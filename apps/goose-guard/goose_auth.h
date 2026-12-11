/*
 * goose_auth.h - optional authentication extension of a layer-2 GOOSE frame,
 * as used by goose_guard -k (docs/GOOSE_AUTH.md, section 1 and 5.1).
 *
 * It follows the idea of the IEC 62351-6 security extension; it does not
 * comply with IEC 62351-6. The layout is taken from public descriptions and
 * was not checked against the standard's text.
 *
 * Frame with authentication (offsets from e, the EtherType; a = e + 2):
 *   EtherType 88 b8 | APPID | Length (8 + APDU, extension not counted)
 *   | Reserved1 (high byte as written, bit 15 = simulation; low byte = 56)
 *   | Reserved2 (CRC-16 over the 8 bytes EtherType..Reserved1)
 *   | APDU | 56-byte extension at a + Length:
 *     30 36 a4 34 80 01 01 81 04 00 00 00 00 82 01 00 84 04 00 00 00 01 85 20
 *     then the 32-byte HMAC-SHA256 value.
 * The HMAC covers f[e .. a + Length + 24): everything from the EtherType to
 * the byte before the value, so Reserved1 (with the simulation bit) and the
 * CRC are signed. Destination MAC, source MAC and the 802.1Q tag are not.
 *
 * Plain C, no QNX calls: built and tested on the Linux host as well
 * (tests/test_goose_auth.c). scripts/inject/goose_auth_sample.py is the
 * byte-for-byte reference.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef GOOSE_AUTH_H
#define GOOSE_AUTH_H

#include <stddef.h>
#include <stdint.h>

#include "goose_mac.h"

#define GOOSE_AUTH_EXT_LEN 56
#define GOOSE_AUTH_HEAD_LEN 24   /* extension bytes before the MAC value */

enum goose_auth_result {
    GOOSE_AUTH_OK = 0,
    GOOSE_AUTH_MALFORMED,   /* fixed header not readable, or Length outside the frame */
    GOOSE_AUTH_NO_EXT,      /* Reserved1 low byte is 0 */
    GOOSE_AUTH_BAD_EXT,     /* CRC wrong, length not 56, extension outside the frame, first 24 bytes not as expected */
    GOOSE_AUTH_BAD_MAC,     /* HMAC value does not match (or HMAC could not be computed) */
    GOOSE_AUTH_NOT_PLAIN,   /* seal: Reserved1 low byte or Reserved2 not zero */
    GOOSE_AUTH_TOO_LONG     /* seal: plain frame + 56 would be longer than max */
};

/* CRC-16 of p[0..n): polynomial 0x1021 reflected (0x8408), initial value
 * 0xFFFF, final XOR 0xFFFF (the X.25 frame check sequence of ISO/IEC 13239,
 * our reading; check value 0x906E for "123456789"). */
uint16_t goose_auth_crc16(const uint8_t* p, size_t n);

/* Add the extension to the plain frame f[0..*n); f has room for max bytes.
 * Bytes after the APDU (Ethernet padding) are dropped first. On success *n
 * is the length on the wire. On any other result f and *n are unchanged. */
enum goose_auth_result goose_auth_seal(uint8_t* f, size_t* n, size_t max, const uint8_t key[GOOSE_KEY_LEN]);

/* The checks that need no key: header readable, extension present, CRC,
 * extension length, extension inside the frame, its first 24 bytes. */
enum goose_auth_result goose_auth_check(const uint8_t* f, size_t n);

/* goose_auth_check(), then the HMAC value. The frame is not changed. */
enum goose_auth_result goose_auth_verify(const uint8_t* f, size_t n, const uint8_t key[GOOSE_KEY_LEN]);

/* Remove the extension of a frame that goose_auth_verify() accepted:
 * Reserved1 low byte and Reserved2 back to 0, *n = end of the APDU. */
void goose_auth_strip(uint8_t* f, size_t* n);

/* goose_auth_verify(), then goose_auth_strip() if it returned OK. */
enum goose_auth_result goose_auth_open(uint8_t* f, size_t* n, const uint8_t key[GOOSE_KEY_LEN]);

/* First 4 bytes of HMAC-SHA256(key, "goose_guard key id v1"). Returns 0 or -1. */
int goose_auth_key_id(const uint8_t key[GOOSE_KEY_LEN], uint8_t id[4]);

/* Short English name of a result, for log lines. */
const char* goose_auth_result_text(enum goose_auth_result r);

#endif
