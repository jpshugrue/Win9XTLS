/*
 * w9x_entropy.h -- entropy pool that seeds wolfSSL's DRBG.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Windows 9x has no trustworthy single randomness source, so the pool mixes
 * many weak ones through SHA-256 and keeps a conservative estimate of how
 * many bits of real entropy it has been given ("credit"). Seeding refuses to
 * proceed until at least W9X_ENTROPY_MIN_BITS have been credited.
 */
#ifndef W9X_ENTROPY_H
#define W9X_ENTROPY_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define W9X_ENTROPY_MIN_BITS 256u
#define W9X_SEEDFILE_LEN     64u

/* Lock taken around every pool operation (NULL: none). Set by
 * w9xtls_global_init so connections on several threads can seed at once. */
struct w9xp_mutex;
void     w9x_entropy_set_lock(struct w9xp_mutex *m);

/* Reset the pool (tests only). */
void     w9x_entropy_reset(void);

/* Mix data into the pool and credit `bits` bits of estimated entropy. */
void     w9x_entropy_add(const void *data, size_t len, unsigned bits);

/* Current credited entropy, capped at 4096. */
unsigned w9x_entropy_bits(void);

/* Gather from every available platform source until the pool is full or
 * sources are exhausted. Returns the credited total. */
unsigned w9x_entropy_gather(void);

/* Produce output bytes. Returns 0 on success, -1 if the pool has not been
 * credited with W9X_ENTROPY_MIN_BITS (it gathers first). Each call ratchets
 * the pool state forward so earlier outputs cannot be recomputed. */
int      w9x_entropy_extract(unsigned char *out, size_t len);

/* Seed file: persists entropy between runs (credited at most 128 bits on
 * load, and only if the file is the expected size). The file is rewritten
 * immediately after loading so the same seed is never used twice. */
int      w9x_entropy_load_seedfile(const char *path);
int      w9x_entropy_save_seedfile(const char *path);

/* For GUI applications: feed window-message data (message id, wParam,
 * lParam, time, cursor). Credits 1 bit per 8 events whose timing differs. */
void     w9x_entropy_add_event(unsigned long a, unsigned long b,
                               unsigned long c);

#ifdef __cplusplus
}
#endif
#endif
