/*
 * w98_sha256.c -- FIPS 180-4 SHA-256, portable C89.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <string.h>
#include "w98_sha256.h"

#define M32(x)      ((x) & 0xFFFFFFFFUL)
#define ROR(x, n)   M32(((x) >> (n)) | ((x) << (32 - (n))))
#define CH(x,y,z)   (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z)  (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define S0(x)       (ROR(x, 2) ^ ROR(x, 13) ^ ROR(x, 22))
#define S1(x)       (ROR(x, 6) ^ ROR(x, 11) ^ ROR(x, 25))
#define s0(x)       (ROR(x, 7) ^ ROR(x, 18) ^ (M32(x) >> 3))
#define s1(x)       (ROR(x, 17) ^ ROR(x, 19) ^ (M32(x) >> 10))

static const w98_u32 K[64] = {
    0x428a2f98UL,0x71374491UL,0xb5c0fbcfUL,0xe9b5dba5UL,0x3956c25bUL,0x59f111f1UL,0x923f82a4UL,0xab1c5ed5UL,
    0xd807aa98UL,0x12835b01UL,0x243185beUL,0x550c7dc3UL,0x72be5d74UL,0x80deb1feUL,0x9bdc06a7UL,0xc19bf174UL,
    0xe49b69c1UL,0xefbe4786UL,0x0fc19dc6UL,0x240ca1ccUL,0x2de92c6fUL,0x4a7484aaUL,0x5cb0a9dcUL,0x76f988daUL,
    0x983e5152UL,0xa831c66dUL,0xb00327c8UL,0xbf597fc7UL,0xc6e00bf3UL,0xd5a79147UL,0x06ca6351UL,0x14292967UL,
    0x27b70a85UL,0x2e1b2138UL,0x4d2c6dfcUL,0x53380d13UL,0x650a7354UL,0x766a0abbUL,0x81c2c92eUL,0x92722c85UL,
    0xa2bfe8a1UL,0xa81a664bUL,0xc24b8b70UL,0xc76c51a3UL,0xd192e819UL,0xd6990624UL,0xf40e3585UL,0x106aa070UL,
    0x19a4c116UL,0x1e376c08UL,0x2748774cUL,0x34b0bcb5UL,0x391c0cb3UL,0x4ed8aa4aUL,0x5b9cca4fUL,0x682e6ff3UL,
    0x748f82eeUL,0x78a5636fUL,0x84c87814UL,0x8cc70208UL,0x90befffaUL,0xa4506cebUL,0xbef9a3f7UL,0xc67178f2UL
};

static void compress(w98_sha256_ctx *c, const unsigned char *p)
{
    w98_u32 w[64], a, b, cc, d, e, f, g, h, t1, t2;
    int i;

    for (i = 0; i < 16; i++) {
        w[i] = ((w98_u32)p[4*i] << 24) | ((w98_u32)p[4*i+1] << 16) |
               ((w98_u32)p[4*i+2] << 8) | (w98_u32)p[4*i+3];
    }
    for (i = 16; i < 64; i++)
        w[i] = M32(s1(w[i-2]) + w[i-7] + s0(w[i-15]) + w[i-16]);

    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3];
    e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (i = 0; i < 64; i++) {
        t1 = M32(h + S1(e) + CH(e, f, g) + K[i] + w[i]);
        t2 = M32(S0(a) + MAJ(a, b, cc));
        h = g; g = f; f = e; e = M32(d + t1);
        d = cc; cc = b; b = a; a = M32(t1 + t2);
    }
    c->h[0] = M32(c->h[0] + a); c->h[1] = M32(c->h[1] + b);
    c->h[2] = M32(c->h[2] + cc); c->h[3] = M32(c->h[3] + d);
    c->h[4] = M32(c->h[4] + e); c->h[5] = M32(c->h[5] + f);
    c->h[6] = M32(c->h[6] + g); c->h[7] = M32(c->h[7] + h);
}

void w98_sha256_init(w98_sha256_ctx *c)
{
    c->h[0] = 0x6a09e667UL; c->h[1] = 0xbb67ae85UL;
    c->h[2] = 0x3c6ef372UL; c->h[3] = 0xa54ff53aUL;
    c->h[4] = 0x510e527fUL; c->h[5] = 0x9b05688cUL;
    c->h[6] = 0x1f83d9abUL; c->h[7] = 0x5be0cd19UL;
    c->len_lo = c->len_hi = 0;
    c->used = 0;
}

void w98_sha256_update(w98_sha256_ctx *c, const void *data, size_t len)
{
    const unsigned char *p = (const unsigned char *)data;
    w98_u32 old = c->len_lo;

    c->len_lo = M32(c->len_lo + (w98_u32)len);
    if (c->len_lo < old) c->len_hi = M32(c->len_hi + 1);

    while (len > 0) {
        size_t n = 64 - c->used;
        if (n > len) n = len;
        memcpy(c->buf + c->used, p, n);
        c->used += (unsigned)n; p += n; len -= n;
        if (c->used == 64) { compress(c, c->buf); c->used = 0; }
    }
}

void w98_sha256_final(w98_sha256_ctx *c, unsigned char out[W98_SHA256_LEN])
{
    w98_u32 bits_hi = M32((c->len_hi << 3) | (c->len_lo >> 29));
    w98_u32 bits_lo = M32(c->len_lo << 3);
    int i;

    c->buf[c->used++] = 0x80;
    if (c->used > 56) {
        memset(c->buf + c->used, 0, 64 - c->used);
        compress(c, c->buf);
        c->used = 0;
    }
    memset(c->buf + c->used, 0, 56 - c->used);
    for (i = 0; i < 4; i++) {
        c->buf[56 + i] = (unsigned char)(bits_hi >> (24 - 8 * i));
        c->buf[60 + i] = (unsigned char)(bits_lo >> (24 - 8 * i));
    }
    compress(c, c->buf);
    for (i = 0; i < 8; i++) {
        out[4*i]   = (unsigned char)(c->h[i] >> 24);
        out[4*i+1] = (unsigned char)(c->h[i] >> 16);
        out[4*i+2] = (unsigned char)(c->h[i] >> 8);
        out[4*i+3] = (unsigned char)(c->h[i]);
    }
    memset(c, 0, sizeof(*c));
}

void w98_sha256(const void *data, size_t len, unsigned char out[W98_SHA256_LEN])
{
    w98_sha256_ctx c;
    w98_sha256_init(&c);
    w98_sha256_update(&c, data, len);
    w98_sha256_final(&c, out);
}
