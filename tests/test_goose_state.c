/*
 * test_goose_state.c - host unit test for apps/goose-guard/goose_state.c, the
 * file format of goose_guard's saved replay state (-s). Build and run
 * (Linux): scripts/host-tests.sh (AddressSanitizer, UndefinedBehaviorSanitizer).
 * The keys are fixed test values made here, not the demo key.
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "goose_state.h"

static int fails;

static void
expect(const char* name, int cond)
{
    printf("%s  %s\n", cond ? "PASS" : "FAIL", name);
    if (!cond)
        fails++;
}

int
main(void)
{
    uint8_t key[GOOSE_KEY_LEN], other[GOOSE_KEY_LEN];
    for (int i = 0; i < GOOSE_KEY_LEN; i++) {
        key[i] = (uint8_t) (i * 13 + 5);
        other[i] = (uint8_t) (i * 13 + 6);
    }
    struct goose_state_entry in[GOOSE_STATE_MAX], out[GOOSE_STATE_MAX];
    memset(in, 0, sizeof(in));
    for (int i = 0; i < GOOSE_STATE_MAX; i++) {
        in[i].appid = (uint16_t) (0x3001 + i);
        in[i].stNum = 0x01020304u + (uint32_t) i;
        in[i].sqNum = 0xfffffff0u + (uint32_t) i;
        in[i].t = 0x1122334455667788ull + (uint64_t) i;
    }
    uint8_t f[GOOSE_STATE_LEN], g[GOOSE_STATE_LEN];
    unsigned n = 99;

    expect("file length is 12 + 32 * 18 + 32 = 620 bytes", GOOSE_STATE_LEN == 620);
    expect("encode 2 entries", goose_state_encode(key, in, 2, f) == GOOSE_STATE_OK);
    expect("header: magic GGRS, version 1, count 2",
           memcmp(f, "GGRS\0\0\0\1\0\0\0\2", 12) == 0);
    expect("entry 1 big-endian: APPID 3001, stNum, sqNum, t",
           memcmp(f + 12, "\x30\x01\x01\x02\x03\x04\xff\xff\xff\xf0\x11\x22\x33\x44\x55\x66\x77\x88", 18) == 0);
    int zero = 1;
    for (size_t k = 12 + 2 * 18; k < GOOSE_STATE_LEN - GOOSE_MAC_LEN; k++)
        zero &= f[k] == 0;
    expect("unused entries are zero", zero);
    expect("decode gives the 2 entries back",
           goose_state_decode(key, f, sizeof(f), out, &n) == GOOSE_STATE_OK && n == 2 &&
               memcmp(&out[0], &in[0], sizeof(out[0])) == 0 && memcmp(&out[1], &in[1], sizeof(out[1])) == 0);
    expect("encode and decode 0 entries",
           goose_state_encode(key, in, 0, g) == GOOSE_STATE_OK && goose_state_decode(key, g, sizeof(g), out, &n) ==
               GOOSE_STATE_OK && n == 0);
    expect("encode and decode 32 entries",
           goose_state_encode(key, in, GOOSE_STATE_MAX, g) == GOOSE_STATE_OK &&
               goose_state_decode(key, g, sizeof(g), out, &n) == GOOSE_STATE_OK && n == GOOSE_STATE_MAX &&
               memcmp(out, in, sizeof(in)) == 0);
    expect("encode 33 entries refused", goose_state_encode(key, in, GOOSE_STATE_MAX + 1, g) == GOOSE_STATE_ERROR);

    n = 99;
    expect("another key: BAD_MAC, no entries", goose_state_decode(other, f, sizeof(f), out, &n) == GOOSE_STATE_BAD_MAC && n == 0);
    expect("one byte short: BAD_SIZE", goose_state_decode(key, f, sizeof(f) - 1, out, &n) == GOOSE_STATE_BAD_SIZE);
    uint8_t* big = malloc(GOOSE_STATE_LEN + 1);
    memcpy(big, f, GOOSE_STATE_LEN);
    big[GOOSE_STATE_LEN] = 0;
    expect("one byte long: BAD_SIZE", goose_state_decode(key, big, GOOSE_STATE_LEN + 1, out, &n) == GOOSE_STATE_BAD_SIZE);
    free(big);
    expect("empty: BAD_SIZE", goose_state_decode(key, NULL, 0, out, &n) == GOOSE_STATE_BAD_SIZE);

    /* Every single-bit change anywhere in the file is refused. */
    int all = 1;
    for (size_t k = 0; k < GOOSE_STATE_LEN; k++)
        for (int b = 0; b < 8; b++) {
            memcpy(g, f, sizeof(f));
            g[k] ^= (uint8_t) (1u << b);
            n = 99;
            if (goose_state_decode(key, g, sizeof(g), out, &n) != GOOSE_STATE_BAD_MAC || n != 0)
                all = 0;
        }
    expect("every single-bit change of the file (4960 cases): BAD_MAC", all);

    /* A file with the right MAC but a bad field (only someone with the key can
     * make one): BAD_FORMAT, no entries. */
    struct { const char* name; size_t at; uint8_t v; } bad[] = {
        { "magic wrong", 0, 'X' }, { "version 2", 7, 2 }, { "count 33", 11, 33 },
    };
    for (size_t c = 0; c < sizeof(bad) / sizeof(bad[0]); c++) {
        memcpy(g, f, sizeof(f));
        g[bad[c].at] = bad[c].v;
        /* re-sign the changed body, as a key holder could */
        uint8_t mac[GOOSE_MAC_LEN];
        goose_mac(key, g, GOOSE_STATE_LEN - GOOSE_MAC_LEN, mac);
        memcpy(g + GOOSE_STATE_LEN - GOOSE_MAC_LEN, mac, GOOSE_MAC_LEN);
        n = 99;
        char name[96];
        snprintf(name, sizeof(name), "re-signed file, %s: BAD_FORMAT, no entries", bad[c].name);
        expect(name, goose_state_decode(key, g, sizeof(g), out, &n) == GOOSE_STATE_BAD_FORMAT && n == 0);
    }
    expect("result texts", strcmp(goose_state_result_text(GOOSE_STATE_BAD_MAC),
                                  "MAC does not match (changed, or made with another key)") == 0);

    printf("%s\n", fails ? "RESULT: FAIL" : "RESULT: PASS");
    return fails ? 1 : 0;
}
