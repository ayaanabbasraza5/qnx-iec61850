/*
 * goose_state.c - file format of goose_guard's saved replay state (see goose_state.h).
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <string.h>

#include "goose_state.h"

static void
put(uint8_t* p, uint64_t v, int bytes)
{
    for (int i = bytes - 1; i >= 0; i--) {
        p[i] = (uint8_t) v;
        v >>= 8;
    }
}

static uint64_t
get(const uint8_t* p, int bytes)
{
    uint64_t v = 0;
    for (int i = 0; i < bytes; i++)
        v = (v << 8) | p[i];
    return v;
}

enum goose_state_result
goose_state_encode(const uint8_t key[GOOSE_KEY_LEN], const struct goose_state_entry* e, unsigned n,
                   uint8_t out[GOOSE_STATE_LEN])
{
    if (key == NULL || out == NULL || n > GOOSE_STATE_MAX || (n > 0 && e == NULL))
        return GOOSE_STATE_ERROR;
    memset(out, 0, GOOSE_STATE_LEN);
    put(out, GOOSE_STATE_MAGIC, 4);
    put(out + 4, GOOSE_STATE_VERSION, 4);
    put(out + 8, n, 4);
    for (unsigned i = 0; i < n; i++) {
        uint8_t* p = out + GOOSE_STATE_HEAD_LEN + i * GOOSE_STATE_ENTRY_LEN;
        put(p, e[i].appid, 2);
        put(p + 2, e[i].stNum, 4);
        put(p + 6, e[i].sqNum, 4);
        put(p + 10, e[i].t, 8);
    }
    const size_t body = GOOSE_STATE_LEN - GOOSE_MAC_LEN;
    if (goose_mac(key, out, body, out + body) != 0) {
        memset(out, 0, GOOSE_STATE_LEN);
        return GOOSE_STATE_ERROR;
    }
    return GOOSE_STATE_OK;
}

enum goose_state_result
goose_state_decode(const uint8_t key[GOOSE_KEY_LEN], const uint8_t* in, size_t len,
                   struct goose_state_entry e[GOOSE_STATE_MAX], unsigned* n)
{
    if (n != NULL)
        *n = 0;
    if (key == NULL || n == NULL || e == NULL || (in == NULL && len > 0))
        return GOOSE_STATE_ERROR;
    if (len != GOOSE_STATE_LEN)
        return GOOSE_STATE_BAD_SIZE;
    const size_t body = GOOSE_STATE_LEN - GOOSE_MAC_LEN;
    uint8_t mac[GOOSE_MAC_LEN];
    if (goose_mac(key, in, body, mac) != 0)
        return GOOSE_STATE_ERROR;
    int same = goose_mac_equal(mac, in + body, GOOSE_MAC_LEN);
    goose_mac_wipe(mac, sizeof(mac));
    if (!same)
        return GOOSE_STATE_BAD_MAC;
    uint64_t count = get(in + 8, 4);
    if (get(in, 4) != GOOSE_STATE_MAGIC || get(in + 4, 4) != GOOSE_STATE_VERSION || count > GOOSE_STATE_MAX)
        return GOOSE_STATE_BAD_FORMAT;
    for (unsigned i = 0; i < (unsigned) count; i++) {
        const uint8_t* p = in + GOOSE_STATE_HEAD_LEN + i * GOOSE_STATE_ENTRY_LEN;
        e[i].appid = (uint16_t) get(p, 2);
        e[i].stNum = (uint32_t) get(p + 2, 4);
        e[i].sqNum = (uint32_t) get(p + 6, 4);
        e[i].t = get(p + 10, 8);
    }
    *n = (unsigned) count;
    return GOOSE_STATE_OK;
}

const char*
goose_state_result_text(enum goose_state_result r)
{
    switch (r) {
    case GOOSE_STATE_OK: return "ok";
    case GOOSE_STATE_BAD_SIZE: return "wrong size";
    case GOOSE_STATE_BAD_MAC: return "MAC does not match (changed, or made with another key)";
    case GOOSE_STATE_BAD_FORMAT: return "magic, version or count wrong";
    case GOOSE_STATE_ERROR: return "HMAC could not be computed";
    }
    return "unknown";
}
