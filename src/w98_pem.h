/*
 * w98_pem.h -- minimal PEM (base64) certificate decoding.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef W98_PEM_H
#define W98_PEM_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Find the next "-----BEGIN CERTIFICATE-----" block in text[0..len) starting
 * at *pos, decode it into der (capacity der_cap) and advance *pos past the
 * END line. Returns the DER length, 0 when no more blocks, -1 on error. */
long w98_pem_next_cert(const char *text, size_t len, size_t *pos,
                       unsigned char *der, size_t der_cap);

/* Decode standard base64, skipping whitespace. Returns bytes written or -1. */
long w98_base64_decode(const char *in, size_t in_len,
                       unsigned char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif
#endif
