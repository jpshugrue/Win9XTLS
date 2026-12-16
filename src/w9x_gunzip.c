/*
 * w9x_gunzip.c -- streaming gzip (RFC 1952) decoder on top of miniz.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdlib.h>
#include <string.h>

#include "w9x_gunzip.h"
#include "w9x_miniz.h"

#define OUT_CHUNK 4096

/* Where we are in the current member. */
enum {
    S_MAGIC1, S_MAGIC2, S_METHOD, S_FLAGS, S_SKIP6,     /* fixed header   */
    S_XLEN1, S_XLEN2, S_EXTRA,                          /* FEXTRA         */
    S_NAME, S_COMMENT,                                  /* FNAME/FCOMMENT */
    S_HCRC,                                             /* FHCRC          */
    S_DATA,                                             /* deflate data   */
    S_TRAILER,                                          /* CRC32 + ISIZE  */
    S_BETWEEN                                           /* member done    */
};

#define F_HCRC    0x02
#define F_EXTRA   0x04
#define F_NAME    0x08
#define F_COMMENT 0x10
#define F_RESERVED 0xE0

struct w9x_gunzip {
    int           state;
    int           err;          /* sticky error, W9XGZ_OK if none */
    int           flags;
    unsigned long count;        /* bytes left in a fixed-size field */
    unsigned char trailer[8];
    int           members;      /* completed members */
    int           inflating;    /* mz_stream initialized */
    mz_stream     zs;
    mz_ulong      crc;          /* CRC-32 of this member's output */
    unsigned long member_out;   /* this member's output length (mod 2^32) */
    unsigned long total_out;
    unsigned long limit;
    w9xgz_out_fn  out;
    void         *user;
    unsigned char obuf[OUT_CHUNK];
};

w9x_gunzip *w9xgz_new(unsigned long limit, w9xgz_out_fn out, void *user)
{
    w9x_gunzip *g = (w9x_gunzip *)calloc(1, sizeof(*g));
    if (g == NULL) return NULL;
    g->state = S_MAGIC1;
    g->limit = limit;
    g->out = out;
    g->user = user;
    return g;
}

void w9xgz_free(w9x_gunzip *g)
{
    if (g == NULL) return;
    if (g->inflating) mz_inflateEnd(&g->zs);
    free(g);
}

unsigned long w9xgz_total_out(const w9x_gunzip *g)
{
    return g ? g->total_out : 0;
}

static int fail(w9x_gunzip *g, int err)
{
    if (g->err == W9XGZ_OK) g->err = err;
    return g->err;
}

/* Hand over produced bytes: CRC, length, limit, callback. */
static int emit(w9x_gunzip *g, const unsigned char *p, size_t n)
{
    if (n == 0) return W9XGZ_OK;
    if (g->limit && (n > g->limit || g->total_out > g->limit - n))
        return fail(g, W9XGZ_ERR_LIMIT);
    g->crc = mz_crc32(g->crc, p, n);
    g->member_out = (g->member_out + (unsigned long)n) & 0xFFFFFFFFUL;
    g->total_out += (unsigned long)n;
    if (g->out && g->out(g->user, (const char *)p, (int)n) != 0)
        return fail(g, W9XGZ_ERR_ABORT);
    return W9XGZ_OK;
}

static int start_member_data(w9x_gunzip *g)
{
    memset(&g->zs, 0, sizeof(g->zs));
    if (mz_inflateInit2(&g->zs, -MZ_DEFAULT_WINDOW_BITS) != MZ_OK)
        return fail(g, W9XGZ_ERR_NOMEM);
    g->inflating = 1;
    g->crc = MZ_CRC32_INIT;
    g->member_out = 0;
    g->state = S_DATA;
    return W9XGZ_OK;
}

/* Run the inflater over as much input as it takes. Returns the number of
 * input bytes consumed, or -1 on error. Sets state to S_TRAILER at the end
 * of the deflate data. */
static long inflate_some(w9x_gunzip *g, const unsigned char *in, size_t len)
{
    size_t used = 0;
    for (;;) {
        int r;
        size_t room = len - used;
        g->zs.next_in = in + used;
        g->zs.avail_in = (unsigned int)(room > 0x7FFFFFFFUL ? 0x7FFFFFFFUL : room);
        g->zs.next_out = g->obuf;
        g->zs.avail_out = sizeof(g->obuf);
        r = mz_inflate(&g->zs, MZ_SYNC_FLUSH);
        used = (size_t)(g->zs.next_in - in);
        if (emit(g, g->obuf, sizeof(g->obuf) - g->zs.avail_out) != W9XGZ_OK) return -1;
        if (r == MZ_STREAM_END) {
            mz_inflateEnd(&g->zs);
            g->inflating = 0;
            g->state = S_TRAILER;
            g->count = 0;
            return (long)used;
        }
        if (r == MZ_BUF_ERROR) {
            /* No progress possible: needs more input (or output room, but
             * the output buffer was empty, so it's input). */
            if (used < len) { fail(g, W9XGZ_ERR_DATA); return -1; }
            return (long)used;
        }
        if (r != MZ_OK) { fail(g, W9XGZ_ERR_DATA); return -1; }
        if (used == len && g->zs.avail_out != 0) return (long)used;  /* drained */
    }
}

/* After a header field: go to the next optional field the flags call for,
 * or start the compressed data. */
static int next_field(w9x_gunzip *g, int done)
{
    if (done < S_XLEN1 && (g->flags & F_EXTRA)) { g->state = S_XLEN1; return W9XGZ_OK; }
    if (done < S_NAME && (g->flags & F_NAME)) { g->state = S_NAME; return W9XGZ_OK; }
    if (done < S_COMMENT && (g->flags & F_COMMENT)) { g->state = S_COMMENT; return W9XGZ_OK; }
    if (done < S_HCRC && (g->flags & F_HCRC)) { g->state = S_HCRC; g->count = 2; return W9XGZ_OK; }
    return start_member_data(g);
}

int w9xgz_feed(w9x_gunzip *g, const unsigned char *in, size_t len)
{
    size_t i = 0;
    if (g == NULL) return W9XGZ_ERR_DATA;
    if (g->err) return g->err;

    while (i < len) {
        unsigned char b;
        if (g->state == S_DATA) {
            long n = inflate_some(g, in + i, len - i);
            if (n < 0) return g->err;
            i += (size_t)n;
            continue;
        }
        b = in[i++];
        switch (g->state) {
        case S_BETWEEN:                 /* another member follows */
        case S_MAGIC1:
            if (b != 0x1F) return fail(g, W9XGZ_ERR_DATA);
            g->state = S_MAGIC2; break;
        case S_MAGIC2:
            if (b != 0x8B) return fail(g, W9XGZ_ERR_DATA);
            g->state = S_METHOD; break;
        case S_METHOD:
            if (b != 8) return fail(g, W9XGZ_ERR_DATA);     /* deflate only */
            g->state = S_FLAGS; break;
        case S_FLAGS:
            if (b & F_RESERVED) return fail(g, W9XGZ_ERR_DATA);
            g->flags = b;
            g->state = S_SKIP6; g->count = 6;               /* MTIME XFL OS */
            break;
        case S_SKIP6:
            if (--g->count) break;
            if (next_field(g, S_SKIP6) != W9XGZ_OK) return g->err;
            break;
        case S_XLEN1:
            g->count = b; g->state = S_XLEN2; break;
        case S_XLEN2:
            g->count |= (unsigned long)b << 8;
            if (g->count) g->state = S_EXTRA;
            else if (next_field(g, S_EXTRA) != W9XGZ_OK) return g->err;
            break;
        case S_EXTRA:
            if (--g->count) break;
            if (next_field(g, S_EXTRA) != W9XGZ_OK) return g->err;
            break;
        case S_NAME:
            if (b != 0) break;
            if (next_field(g, S_NAME) != W9XGZ_OK) return g->err;
            break;
        case S_COMMENT:
            if (b != 0) break;
            if (next_field(g, S_COMMENT) != W9XGZ_OK) return g->err;
            break;
        case S_HCRC:                    /* header CRC: accepted, not checked */
            if (--g->count) break;
            if (next_field(g, S_HCRC) != W9XGZ_OK) return g->err;
            break;
        case S_TRAILER:
            g->trailer[g->count++] = b;
            if (g->count == 8) {
                unsigned long crc = (unsigned long)g->trailer[0] |
                    ((unsigned long)g->trailer[1] << 8) |
                    ((unsigned long)g->trailer[2] << 16) |
                    ((unsigned long)g->trailer[3] << 24);
                unsigned long isize = (unsigned long)g->trailer[4] |
                    ((unsigned long)g->trailer[5] << 8) |
                    ((unsigned long)g->trailer[6] << 16) |
                    ((unsigned long)g->trailer[7] << 24);
                if (crc != (unsigned long)(g->crc & 0xFFFFFFFFUL) || isize != g->member_out)
                    return fail(g, W9XGZ_ERR_DATA);
                g->members++;
                g->state = S_BETWEEN;
            }
            break;
        default:
            return fail(g, W9XGZ_ERR_DATA);
        }
    }
    return W9XGZ_OK;
}

int w9xgz_finish(w9x_gunzip *g)
{
    if (g == NULL) return W9XGZ_ERR_DATA;
    if (g->err) return g->err;
    if (g->state != S_BETWEEN || g->members == 0) return fail(g, W9XGZ_ERR_TRUNC);
    return W9XGZ_OK;
}

const char *w9xgz_strerror(int err)
{
    switch (err) {
    case W9XGZ_OK:        return "ok";
    case W9XGZ_ERR_NOMEM: return "out of memory";
    case W9XGZ_ERR_DATA:  return "corrupt gzip data";
    case W9XGZ_ERR_LIMIT: return "decompressed data larger than allowed";
    case W9XGZ_ERR_ABORT: return "stopped";
    case W9XGZ_ERR_TRUNC: return "gzip data ends early";
    default:              return "unknown gzip error";
    }
}
