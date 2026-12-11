/*
 * w9x_sha256.h -- small standalone SHA-256 used by the entropy pool.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Kept independent of wolfCrypt so the entropy code can be unit-tested and
 * reused without pulling in the TLS stack.
 */
#ifndef W9X_SHA256_H
#define W9X_SHA256_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define W9X_SHA256_LEN 32

/* 32-bit unsigned type without relying on <stdint.h> (absent in VC6). */
#if defined(UINT_MAX_IS_32)
typedef unsigned int w9x_u32;
#else
typedef unsigned long w9x_u32;   /* >= 32 bits everywhere; masked as needed */
#endif

typedef struct {
    w9x_u32       h[8];
    w9x_u32       len_lo, len_hi;  /* message length in bytes (64-bit)      */
    unsigned char buf[64];
    unsigned      used;
} w9x_sha256_ctx;

void w9x_sha256_init(w9x_sha256_ctx *c);
void w9x_sha256_update(w9x_sha256_ctx *c, const void *data, size_t len);
void w9x_sha256_final(w9x_sha256_ctx *c, unsigned char out[W9X_SHA256_LEN]);
void w9x_sha256(const void *data, size_t len, unsigned char out[W9X_SHA256_LEN]);

#ifdef __cplusplus
}
#endif
#endif
