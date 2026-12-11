/*
 * goose_mac.h - HMAC-SHA256 for the optional GOOSE authentication of
 * goose_guard (docs/GOOSE_AUTH.md). The only file that calls OpenSSL is
 * goose_mac_openssl.c; it uses the libcrypto of the QNX SDP (OpenSSL 3.0,
 * Apache License 2.0) on the target and the system's libcrypto.so.3 on the
 * Linux host.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef GOOSE_MAC_H
#define GOOSE_MAC_H

#include <stddef.h>
#include <stdint.h>

#define GOOSE_MAC_LEN 32
#define GOOSE_KEY_LEN 32

/* HMAC-SHA256 of d[0..n) with a 32-byte key. Returns 0, or -1 on failure. */
int goose_mac(const uint8_t key[GOOSE_KEY_LEN], const uint8_t* d, size_t n, uint8_t out[GOOSE_MAC_LEN]);

/* 1 if a[0..n) equals b[0..n), else 0. The time taken does not depend on
 * where the two differ (CRYPTO_memcmp). */
int goose_mac_equal(const uint8_t* a, const uint8_t* b, size_t n);

/* RFC 4231 test case 2 against its known answer. Returns 0 if it matches. */
int goose_mac_selftest(void);

/* Overwrite p[0..n) with zeros in a way the compiler does not remove
 * (OPENSSL_cleanse). */
void goose_mac_wipe(void* p, size_t n);

#endif
