/*
 * goose_mac_openssl.c - goose_mac.h on OpenSSL 3 libcrypto.
 *
 * Calls only HMAC() (the one-shot form, not deprecated in OpenSSL 3.0),
 * EVP_sha256(), CRYPTO_memcmp() and OPENSSL_cleanse(). The QNX SDP has the
 * OpenSSL headers; the Linux host used for the unit tests has the runtime
 * library but may lack the headers, so the four prototypes are declared here
 * when <openssl/hmac.h> is not available (link with -l:libcrypto.so.3).
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "goose_mac.h"

#include <string.h>

#if defined(__has_include)
#if __has_include(<openssl/hmac.h>)
#define HAVE_OPENSSL_HEADERS 1
#endif
#endif

#ifdef HAVE_OPENSSL_HEADERS
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#else
typedef struct evp_md_st EVP_MD;
const EVP_MD* EVP_sha256(void);
unsigned char* HMAC(const EVP_MD* evp_md, const void* key, int key_len, const unsigned char* data, size_t data_len,
                    unsigned char* md, unsigned int* md_len);
int CRYPTO_memcmp(const void* in_a, const void* in_b, size_t len);
void OPENSSL_cleanse(void* ptr, size_t len);
#endif

int
goose_mac(const uint8_t key[GOOSE_KEY_LEN], const uint8_t* d, size_t n, uint8_t out[GOOSE_MAC_LEN])
{
    unsigned int len = 0;
    if (HMAC(EVP_sha256(), key, GOOSE_KEY_LEN, d, n, out, &len) == NULL || len != GOOSE_MAC_LEN)
        return -1;
    return 0;
}

int
goose_mac_equal(const uint8_t* a, const uint8_t* b, size_t n)
{
    return CRYPTO_memcmp(a, b, n) == 0;
}

void
goose_mac_wipe(void* p, size_t n)
{
    OPENSSL_cleanse(p, n);
}

/* RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?".
 * The key is shorter than 32 bytes, so call HMAC() directly with its length. */
int
goose_mac_selftest(void)
{
    static const char key[] = "Jefe";
    static const char data[] = "what do ya want for nothing?";
    static const uint8_t want[32] = { 0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24,
                                      0x26, 0x08, 0x95, 0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27,
                                      0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43 };
    uint8_t out[32];
    unsigned int len = 0;
    if (HMAC(EVP_sha256(), key, (int) strlen(key), (const unsigned char*) data, strlen(data), out, &len) == NULL ||
        len != sizeof(out))
        return -1;
    return goose_mac_equal(out, want, sizeof(want)) ? 0 : -1;
}
