/*
 * w98_pem.c -- minimal PEM (base64) certificate decoding.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <string.h>
#include "w98_pem.h"

static int b64val(int c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

long w98_base64_decode(const char *in, size_t in_len,
                       unsigned char *out, size_t out_cap)
{
    unsigned long acc = 0;
    int nbits = 0, pad = 0;
    size_t i, n = 0;

    for (i = 0; i < in_len; i++) {
        int c = (unsigned char)in[i], v;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        if (c == '=') { pad++; continue; }
        if (pad) return -1;                 /* data after padding */
        v = b64val(c);
        if (v < 0) return -1;
        acc = ((acc << 6) | (unsigned long)v) & 0xFFFFFFUL;
        nbits += 6;
        if (nbits >= 8) {
            nbits -= 8;
            if (n >= out_cap) return -1;
            out[n++] = (unsigned char)(acc >> nbits);
        }
    }
    if (pad > 2) return -1;
    return (long)n;
}

static const char *find(const char *hay, size_t hay_len, const char *needle)
{
    size_t nl = strlen(needle), i;
    if (nl > hay_len) return NULL;
    for (i = 0; i + nl <= hay_len; i++)
        if (memcmp(hay + i, needle, nl) == 0) return hay + i;
    return NULL;
}

long w98_pem_next_cert(const char *text, size_t len, size_t *pos,
                       unsigned char *der, size_t der_cap)
{
    static const char BEGIN[] = "-----BEGIN CERTIFICATE-----";
    static const char END[]   = "-----END CERTIFICATE-----";
    const char *b, *e;
    long n;

    if (*pos >= len) return 0;
    b = find(text + *pos, len - *pos, BEGIN);
    if (b == NULL) { *pos = len; return 0; }
    b += sizeof(BEGIN) - 1;
    e = find(b, (size_t)(text + len - b), END);
    if (e == NULL) return -1;
    n = w98_base64_decode(b, (size_t)(e - b), der, der_cap);
    *pos = (size_t)(e - text) + sizeof(END) - 1;
    return n <= 0 ? -1 : n;
}
