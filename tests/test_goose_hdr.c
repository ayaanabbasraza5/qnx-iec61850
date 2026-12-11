/*
 * test_goose_hdr.c - host unit test for apps/goose-guard/goose_hdr.c.
 * Build and run (Linux): scripts/host-tests.sh
 * Every case is a frame built here; the bad ones must be refused without a
 * read outside the buffer (run under AddressSanitizer by host-tests.sh).
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "goose_hdr.h"

static int fails;

static void
expect(const char* name, int cond)
{
    printf("%s  %s\n", cond ? "PASS" : "FAIL", name);
    if (!cond)
        fails++;
}

/* Build a tagged GOOSE frame with t, stNum, sqNum; returns its length. */
static size_t
build(unsigned char* f, unsigned stNum, unsigned sqNum, int vlan)
{
    size_t i = 0;
    const unsigned char dst[6] = { 0x01, 0x0c, 0xcd, 0x01, 0x00, 0x30 };
    memcpy(f, dst, 6);
    memset(f + 6, 0x02, 6);
    i = 12;
    if (vlan) {
        f[i++] = 0x81; f[i++] = 0x00; f[i++] = 0x80; f[i++] = 0x00;
    }
    f[i++] = 0x88; f[i++] = 0xb8;
    size_t appid = i;
    f[i++] = 0x30; f[i++] = 0x01;
    size_t lenPos = i;
    i += 2;
    f[i++] = 0; f[i++] = 0; f[i++] = 0; f[i++] = 0;
    size_t pduStart = i;
    f[i++] = 0x61;
    size_t pduLenPos = i++;
    const char* gocb = "QNXRelayA/LLN0$GO$gcbTrip";
    f[i++] = 0x80; f[i++] = (unsigned char) strlen(gocb);
    memcpy(f + i, gocb, strlen(gocb)); i += strlen(gocb);
    f[i++] = 0x81; f[i++] = 2; f[i++] = 0x07; f[i++] = 0xd0;   /* TAL 2000 ms */
    f[i++] = 0x84; f[i++] = 8;
    for (int k = 0; k < 8; k++) f[i++] = (unsigned char) (0x10 + k);
    f[i++] = 0x85; f[i++] = 4;
    f[i++] = (unsigned char) (stNum >> 24); f[i++] = (unsigned char) (stNum >> 16);
    f[i++] = (unsigned char) (stNum >> 8); f[i++] = (unsigned char) stNum;
    f[i++] = 0x86; f[i++] = 1; f[i++] = (unsigned char) sqNum;
    f[pduLenPos] = (unsigned char) (i - pduLenPos - 1);
    size_t apdu = i - appid;
    f[lenPos] = (unsigned char) (apdu >> 8);
    f[lenPos + 1] = (unsigned char) apdu;
    (void) pduStart;
    return i;
}

/* Offset of APPID in a tagged frame: dst, src, 802.1Q tag, EtherType. */
#define A 18

int
main(void)
{
    unsigned char f[256];
    struct goose_hdr h;
    size_t n;

    n = build(f, 7, 3, 1);
    expect("tagged frame parses", goose_hdr_parse(f, n, &h) == 0 && h.stNum == 7 && h.sqNum == 3 &&
                                      h.appid == 0x3001 && h.t == 0x1011121314151617ull);
    n = build(f, 0x01020304, 200, 0);
    expect("untagged frame parses", goose_hdr_parse(f, n, &h) == 0 && h.stNum == 0x01020304 && h.sqNum == 200);

    /* Exact size, no padding: must parse (upstream issue #603 is about such frames). */
    n = build(f, 2, 0, 1);
    unsigned char* exact = malloc(n);
    if (exact == NULL)
        return 2;
    memcpy(exact, f, n);
    expect("exact-size frame in an exact-size buffer parses", goose_hdr_parse(exact, n, &h) == 0);
    free(exact);

    /* Padding after the APDU is allowed. */
    n = build(f, 2, 0, 1);
    memset(f + n, 0, 20);
    expect("padded frame parses", goose_hdr_parse(f, n + 20, &h) == 0);
    expect("TAL read from the frame (2000 ms)", h.tal == 2000);

    /* Every truncation of a good frame must be refused, read only inside the buffer. */
    n = build(f, 2, 1, 1);
    int allRefused = 1;
    for (size_t k = 0; k < n; k++) {
        unsigned char* cut = malloc(k ? k : 1);
        if (cut == NULL)
            return 2;
        memcpy(cut, f, k);
        if (goose_hdr_parse(cut, k, &h) == 0)
            allRefused = 0;
        free(cut);
    }
    expect("every truncated frame refused", allRefused);

    n = build(f, 2, 1, 1);
    f[A + 2] = 0x7f; f[A + 3] = 0xff;             /* APDU length past the end */
    expect("APDU length past the end refused", goose_hdr_parse(f, n, &h) == -1);

    n = build(f, 2, 1, 1);
    f[A + 9] = 0x82; f[A + 10] = 0x7f;            /* PDU long-form length past the end */
    expect("PDU length past the end refused", goose_hdr_parse(f, n, &h) == -1);

    n = build(f, 2, 1, 1);
    f[A + 11] = 0x7f;                             /* gocbRef length past the PDU */
    expect("element length past the PDU refused", goose_hdr_parse(f, n, &h) == -1);

    n = build(f, 2, 1, 1);
    f[A - 2] = 0x08; f[A - 1] = 0x00;             /* EtherType IPv4 */
    expect("wrong EtherType refused", goose_hdr_parse(f, n, &h) == -1);

    n = build(f, 2, 1, 1);
    f[A + 8] = 0x30;                              /* PDU tag not 0x61 */
    expect("wrong PDU tag refused", goose_hdr_parse(f, n, &h) == -1);

    /* Random bytes after a valid Ethernet/GOOSE header: no crash, no out-of-bounds read. */
    srand(1);
    for (int r = 0; r < 20000; r++) {
        size_t len = 22 + (size_t) (rand() % 120);
        unsigned char* b = malloc(len);
        n = build(f, 2, 1, 1);
        memcpy(b, f, len < n ? len : n);
        for (size_t k = 22; k < len; k++)
            if (rand() % 4 == 0)
                b[k] = (unsigned char) rand();
        (void) goose_hdr_parse(b, len, &h);
        free(b);
    }
    expect("20000 random mutations parsed without a crash", 1);

    printf("%s\n", fails ? "RESULT: FAIL" : "RESULT: PASS");
    return fails ? 1 : 0;
}
