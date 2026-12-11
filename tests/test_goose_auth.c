/*
 * test_goose_auth.c - host unit test for apps/goose-guard/goose_auth.c and
 * goose_mac_openssl.c (the optional GOOSE authentication, docs/GOOSE_AUTH.md).
 * Build and run (Linux): scripts/host-tests.sh, which also passes the key
 * file and the output of `goose_auth_sample.py vector KEY`, so the C code is
 * checked byte for byte against the Python reference.
 * Usage: test_goose_auth [KEYFILE VECTORFILE]
 *
 * Copyright 2026 Syed Ayaan Abbas. SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "goose_auth.h"

static int fails;

static void
expect(const char* name, int cond)
{
    printf("%s  %s\n", cond ? "PASS" : "FAIL", name);
    if (!cond)
        fails++;
}

/* A GOOSE frame with t, stNum, sqNum and a short data set; returns its length.
 * pad: number of extra APDU bytes (an octet string in allData) to reach a size. */
static size_t
build(uint8_t* f, int vlan, size_t pad)
{
    size_t i = 0;
    const uint8_t dst[6] = { 0x01, 0x0c, 0xcd, 0x01, 0x00, 0x30 };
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
    f[i++] = 0x61;
    size_t pduLenPos = i;
    i += 3;                                     /* long-form length, 2 bytes */
    f[i++] = 0x81; f[i++] = 2; f[i++] = 0x07; f[i++] = 0xd0;
    f[i++] = 0x84; f[i++] = 8;
    for (int k = 0; k < 8; k++) f[i++] = (uint8_t) (0x10 + k);
    f[i++] = 0x85; f[i++] = 1; f[i++] = 7;
    f[i++] = 0x86; f[i++] = 1; f[i++] = 0;
    for (size_t k = 0; k < pad; k++) f[i++] = (uint8_t) (k * 7 + 1);
    size_t pduLen = i - pduLenPos - 3;
    f[pduLenPos] = 0x82;
    f[pduLenPos + 1] = (uint8_t) (pduLen >> 8);
    f[pduLenPos + 2] = (uint8_t) pduLen;
    size_t apdu = i - appid;
    f[lenPos] = (uint8_t) (apdu >> 8);
    f[lenPos + 1] = (uint8_t) apdu;
    return i;
}

static int
hexDecode(const char* s, uint8_t* out, size_t max, size_t* n)
{
    size_t len = strlen(s), k = 0;
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r'))
        len--;
    if (len % 2 != 0 || len / 2 > max)
        return -1;
    for (size_t i = 0; i < len; i += 2) {
        unsigned v;
        if (sscanf(s + i, "%2x", &v) != 1)
            return -1;
        out[k++] = (uint8_t) v;
    }
    *n = k;
    return 0;
}

static void
crossCheck(const char* keyFile, const char* vecFile)
{
    uint8_t key[GOOSE_KEY_LEN], plain[2000], sealed[2000], mine[2000];
    size_t np = 0, ns = 0;
    FILE* k = fopen(keyFile, "rb");
    int keyOk = k && fread(key, 1, sizeof(key), k) == sizeof(key);
    if (k)
        fclose(k);
    FILE* v = fopen(vecFile, "r");
    char line[8192];
    int ok = keyOk && v != NULL;
    while (ok && fgets(line, sizeof(line), v)) {
        if (strncmp(line, "plain ", 6) == 0)
            ok = hexDecode(line + 6, plain, sizeof(plain), &np) == 0;
        else if (strncmp(line, "sealed ", 7) == 0)
            ok = hexDecode(line + 7, sealed, sizeof(sealed), &ns) == 0;
    }
    if (v)
        fclose(v);
    ok = ok && np > 0 && ns > 0;
    expect("python vector file read (plain and sealed frame)", ok);
    if (!ok)
        return;
    size_t n = np;
    memcpy(mine, plain, np);
    expect("C seal gives the same bytes as goose_auth_sample.py seal",
           goose_auth_seal(mine, &n, sizeof(mine), key) == GOOSE_AUTH_OK && n == ns && memcmp(mine, sealed, ns) == 0);
    n = ns;
    memcpy(mine, sealed, ns);
    expect("C open accepts the Python-sealed frame and returns the plain frame",
           goose_auth_open(mine, &n, key) == GOOSE_AUTH_OK && n == np && memcmp(mine, plain, np) == 0);
    goose_mac_wipe(key, sizeof(key));
}

int
main(int argc, char** argv)
{
    uint8_t key[GOOSE_KEY_LEN], other[GOOSE_KEY_LEN];
    uint8_t f[2000], g[2000], orig[2000];
    size_t n, m, n0;

    for (int i = 0; i < GOOSE_KEY_LEN; i++) {
        key[i] = (uint8_t) (i * 37 + 11);
        other[i] = (uint8_t) (key[i] ^ 0x5a);
    }

    expect("HMAC-SHA256 self-test (RFC 4231 test case 2)", goose_mac_selftest() == 0);
    expect("CRC-16 check value 0x906E for \"123456789\"", goose_auth_crc16((const uint8_t*) "123456789", 9) == 0x906E);

    uint8_t id1[4], id2[4];
    expect("key id: same key, same id; other key, other id",
           goose_auth_key_id(key, id1) == 0 && goose_auth_key_id(key, id2) == 0 && memcmp(id1, id2, 4) == 0 &&
           goose_auth_key_id(other, id2) == 0 && memcmp(id1, id2, 4) != 0);

    for (int vlan = 0; vlan <= 1; vlan++) {
        const char* kind = vlan ? "tagged" : "untagged";
        char name[160];
        n0 = build(orig, vlan, 0);
        memcpy(f, orig, n0);
        n = n0;
        enum goose_auth_result r = goose_auth_seal(f, &n, sizeof(f), key);
        size_t e = vlan ? 16 : 12, a = e + 2;
        snprintf(name, sizeof(name), "%s: seal adds 56 bytes, Reserved1 low byte 56, Reserved2 = CRC", kind);
        uint16_t crc = goose_auth_crc16(f + e, 8);
        expect(name, r == GOOSE_AUTH_OK && n == n0 + 56 && f[a + 4] == 0 && f[a + 5] == 56 &&
                         f[a + 6] == (uint8_t) (crc >> 8) && f[a + 7] == (uint8_t) crc &&
                         f[a + 2] == orig[a + 2] && f[a + 3] == orig[a + 3]);
        snprintf(name, sizeof(name), "%s: verify accepts the sealed frame", kind);
        expect(name, goose_auth_verify(f, n, key) == GOOSE_AUTH_OK);
        memcpy(g, f, n);
        m = n;
        snprintf(name, sizeof(name), "%s: open returns the plain frame, byte for byte", kind);
        expect(name, goose_auth_open(g, &m, key) == GOOSE_AUTH_OK && m == n0 && memcmp(g, orig, n0) == 0);
        snprintf(name, sizeof(name), "%s: wrong key gives BAD_MAC, frame unchanged", kind);
        memcpy(g, f, n);
        m = n;
        expect(name, goose_auth_open(g, &m, other) == GOOSE_AUTH_BAD_MAC && m == n && memcmp(g, f, n) == 0);

        /* Every single-bit change from the EtherType to the end must be
         * refused; changes in dst, src and the VLAN TCI are not covered. */
        int coveredAll = 1, uncoveredPass = 1;
        for (size_t byte = 0; byte < n; byte++) {
            for (int bit = 0; bit < 8; bit++) {
                memcpy(g, f, n);
                g[byte] ^= (uint8_t) (1u << bit);
                enum goose_auth_result rr = goose_auth_verify(g, n, key);
                int notCovered = byte < 12 || (vlan && (byte == 14 || byte == 15));
                if (notCovered && rr != GOOSE_AUTH_OK)
                    uncoveredPass = 0;
                if (!notCovered && byte >= e && rr == GOOSE_AUTH_OK)
                    coveredAll = 0;
            }
        }
        snprintf(name, sizeof(name), "%s: every single-bit change from the EtherType to the end is refused", kind);
        expect(name, coveredAll);
        snprintf(name, sizeof(name), "%s: changes in dst MAC, src MAC%s still verify (not covered, as designed)", kind,
                 vlan ? " and VLAN TCI" : "");
        expect(name, uncoveredPass);

        /* Review item 2: Reserved1 with the simulation bit is inside the signed span. */
        memcpy(g, f, n);
        g[a + 4] ^= 0x80;
        snprintf(name, sizeof(name), "%s: simulation bit flipped: refused (CRC catches it first)", kind);
        expect(name, goose_auth_verify(g, n, key) == GOOSE_AUTH_BAD_EXT);
        crc = goose_auth_crc16(g + e, 8);
        g[a + 6] = (uint8_t) (crc >> 8);
        g[a + 7] = (uint8_t) crc;
        snprintf(name, sizeof(name), "%s: simulation bit flipped and CRC recomputed: BAD_MAC (bit is signed)", kind);
        expect(name, goose_auth_check(g, n) == GOOSE_AUTH_OK && goose_auth_verify(g, n, key) == GOOSE_AUTH_BAD_MAC);

        /* A frame sent with the simulation bit set keeps it, and it is signed. */
        memcpy(g, orig, n0);
        g[a + 4] = 0x80;
        m = n0;
        snprintf(name, sizeof(name), "%s: seal keeps a simulation bit set by the writer, open keeps it", kind);
        expect(name, goose_auth_seal(g, &m, sizeof(g), key) == GOOSE_AUTH_OK && g[a + 4] == 0x80 && g[a + 5] == 56 &&
                         goose_auth_open(g, &m, key) == GOOSE_AUTH_OK && g[a + 4] == 0x80 && g[a + 5] == 0 &&
                         m == n0);
    }

    /* Each result code from one input (tagged frame). */
    n0 = build(orig, 1, 0);
    memcpy(f, orig, n0);
    n = n0;
    goose_auth_seal(f, &n, sizeof(f), key);
    const size_t a = 18;
    expect("NO_EXT: a plain frame", goose_auth_verify(orig, n0, key) == GOOSE_AUTH_NO_EXT);
    expect("MALFORMED: 20-byte frame", goose_auth_verify(f, 20, key) == GOOSE_AUTH_MALFORMED);
    memcpy(g, f, n);
    g[16] = 0x08;
    g[17] = 0x00;
    expect("MALFORMED: EtherType not 88b8", goose_auth_verify(g, n, key) == GOOSE_AUTH_MALFORMED);
    memcpy(g, f, n);
    g[a + 2] = 0x07;
    g[a + 3] = 0xff;
    expect("MALFORMED: Length points outside the frame", goose_auth_verify(g, n, key) == GOOSE_AUTH_MALFORMED);
    memcpy(g, f, n);
    g[a + 7] ^= 0x01;
    expect("BAD_EXT: CRC changed", goose_auth_verify(g, n, key) == GOOSE_AUTH_BAD_EXT);
    memcpy(g, f, n);
    g[a + 5] = 42;
    uint16_t c2 = goose_auth_crc16(g + 16, 8);
    g[a + 6] = (uint8_t) (c2 >> 8);
    g[a + 7] = (uint8_t) c2;
    expect("BAD_EXT: extension length 42 with a correct CRC", goose_auth_verify(g, n, key) == GOOSE_AUTH_BAD_EXT);
    expect("BAD_EXT: last 8 bytes cut off", goose_auth_verify(f, n - 8, key) == GOOSE_AUTH_BAD_EXT);
    memcpy(g, f, n);
    g[n0 + 4] = 0x81;
    expect("BAD_EXT: version field tag changed", goose_auth_verify(g, n, key) == GOOSE_AUTH_BAD_EXT);
    memcpy(g, f, n);
    g[a + 30] ^= 0x01;
    expect("BAD_MAC: one APDU byte changed", goose_auth_verify(g, n, key) == GOOSE_AUTH_BAD_MAC);
    memcpy(g, f, n);
    g[n - 1] ^= 0x01;
    expect("BAD_MAC: last MAC byte changed", goose_auth_verify(g, n, key) == GOOSE_AUTH_BAD_MAC);
    memcpy(g, f, n);
    m = n;
    expect("NOT_PLAIN: sealing a sealed frame", goose_auth_seal(g, &m, sizeof(g), key) == GOOSE_AUTH_NOT_PLAIN &&
                                                    m == n && memcmp(g, f, n) == 0);
    memcpy(g, orig, n0);
    g[a + 7] = 1;
    m = n0;
    expect("NOT_PLAIN: Reserved2 not zero", goose_auth_seal(g, &m, sizeof(g), key) == GOOSE_AUTH_NOT_PLAIN);
    memcpy(g, orig, n0);
    m = 25;
    expect("MALFORMED: seal of a 25-byte frame", goose_auth_seal(g, &m, sizeof(g), key) == GOOSE_AUTH_MALFORMED);

    /* Padding after the APDU is dropped before the extension is added. */
    memcpy(g, orig, n0);
    memset(g + n0, 0xee, 20);
    m = n0 + 20;
    expect("seal drops Ethernet padding after the APDU",
           goose_auth_seal(g, &m, sizeof(g), key) == GOOSE_AUTH_OK && m == n0 + 56 &&
               goose_auth_verify(g, m, key) == GOOSE_AUTH_OK);
    memcpy(g, f, n);
    memset(g + n, 0xee, 10);
    m = n + 10;
    expect("open accepts padding after the extension and removes it",
           goose_auth_open(g, &m, key) == GOOSE_AUTH_OK && m == n0 && memcmp(g, orig, n0) == 0);

    /* Size limit: the largest plain frame that fits a 1518-byte wire frame is 1462. */
    size_t base = build(g, 1, 0);
    size_t big = build(g, 1, 1462 - base);
    m = big;
    expect("1462-byte plain frame seals to 1518 bytes",
           big == 1462 && goose_auth_seal(g, &m, 1518, key) == GOOSE_AUTH_OK && m == 1518);
    big = build(g, 1, 1463 - base);
    memcpy(f, g, big);
    m = big;
    expect("1463-byte plain frame: TOO_LONG, frame unchanged",
           big == 1463 && goose_auth_seal(g, &m, 1518, key) == GOOSE_AUTH_TOO_LONG && m == big &&
               memcmp(f, g, big) == 0);

    if (argc == 3)
        crossCheck(argv[1], argv[2]);
    else
        printf("SKIP  cross-check with goose_auth_sample.py (no KEYFILE VECTORFILE given)\n");

    goose_mac_wipe(key, sizeof(key));
    printf("%s: %d failed\n", fails ? "FAIL" : "OK", fails);
    return fails ? 1 : 0;
}
