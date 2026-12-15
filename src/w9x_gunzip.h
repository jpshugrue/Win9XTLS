/*
 * w9x_gunzip.h -- streaming gzip (RFC 1952) decoder on top of miniz.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Feed compressed bytes in pieces of any size; decompressed bytes come out
 * through a callback. The header may be split anywhere, concatenated
 * members are decoded one after another, and every member's CRC-32 and
 * length are checked.
 */
#ifndef W9X_GUNZIP_H
#define W9X_GUNZIP_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define W9XGZ_OK        0
#define W9XGZ_ERR_NOMEM (-1)
#define W9XGZ_ERR_DATA  (-2)   /* not gzip, corrupt, or CRC/length mismatch */
#define W9XGZ_ERR_LIMIT (-3)   /* output would exceed the limit given      */
#define W9XGZ_ERR_ABORT (-4)   /* the output callback asked to stop        */
#define W9XGZ_ERR_TRUNC (-5)   /* input ended in the middle of a member    */

/* Receives decompressed bytes; return 0 to continue, non-zero to stop. */
typedef int (*w9xgz_out_fn)(void *user, const char *data, int len);

typedef struct w9x_gunzip w9x_gunzip;

/* limit: the most decompressed bytes allowed in total (0 = no limit). */
w9x_gunzip *w9xgz_new(unsigned long limit, w9xgz_out_fn out, void *user);
void        w9xgz_free(w9x_gunzip *g);

/* Decode more input. Returns W9XGZ_OK or an error (sticky). */
int         w9xgz_feed(w9x_gunzip *g, const unsigned char *in, size_t len);

/* Call at the end of the input: W9XGZ_OK only if every member was complete
 * and checked out (at least one member). */
int         w9xgz_finish(w9x_gunzip *g);

/* Decompressed bytes produced so far. */
unsigned long w9xgz_total_out(const w9x_gunzip *g);

const char *w9xgz_strerror(int err);

#ifdef __cplusplus
}
#endif

#endif
