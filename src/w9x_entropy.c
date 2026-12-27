/*
 * w9x_entropy.c -- hash-based entropy pool.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Design (deliberately simple and auditable):
 *   state S (32 bytes), counter n
 *   add(x):      S = SHA256("A" || S || n || len(x) || x);  n++
 *   extract(k):  block_i = SHA256("O" || S || n || i)  for i = 0..
 *                S = SHA256("R" || S || n)                 (ratchet)
 * The credit counter is an estimate; sources are credited conservatively.
 */
#include <stdio.h>
#include <string.h>
#include "w9x_entropy.h"
#include "w9x_sha256.h"
#include "w9x_platform.h"

#define CREDIT_CAP 4096u

static unsigned char g_state[W9X_SHA256_LEN];
static unsigned long g_counter;
static unsigned      g_credit;
static unsigned long g_last_event_tick;
static unsigned      g_event_accum;

/* Every public function holds the lock (recursive, so they can call each
 * other); several threads may be seeding TLS connections at once. */
static struct w9xp_mutex *g_mtx;
#define LOCK()   w9xp_mutex_lock(g_mtx)
#define UNLOCK() w9xp_mutex_unlock(g_mtx)

void w9x_entropy_set_lock(struct w9xp_mutex *m) { g_mtx = m; }

static void put_u32(unsigned char *p, unsigned long v)
{
    p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);  p[3] = (unsigned char)v;
}

void w9x_entropy_reset(void)
{
    LOCK();
    memset(g_state, 0, sizeof(g_state));
    g_counter = 0;
    g_credit = 0;
    g_last_event_tick = 0;
    g_event_accum = 0;
    UNLOCK();
}

void w9x_entropy_add(const void *data, size_t len, unsigned bits)
{
    w9x_sha256_ctx c;
    unsigned char hdr[9];

    LOCK();
    hdr[0] = 'A';
    put_u32(hdr + 1, g_counter);
    put_u32(hdr + 5, (unsigned long)len);
    w9x_sha256_init(&c);
    w9x_sha256_update(&c, hdr, 1);
    w9x_sha256_update(&c, g_state, sizeof(g_state));
    w9x_sha256_update(&c, hdr + 1, 8);
    if (len > 0 && data != NULL)
        w9x_sha256_update(&c, data, len);
    w9x_sha256_final(&c, g_state);
    g_counter++;

    /* Never credit more than the input could possibly hold. */
    if ((unsigned long)bits > (unsigned long)len * 8UL)
        bits = (unsigned)(len * 8);
    g_credit += bits;
    if (g_credit > CREDIT_CAP) g_credit = CREDIT_CAP;
    UNLOCK();
}

unsigned w9x_entropy_bits(void)
{
    return g_credit;
}

unsigned w9x_entropy_gather(void)
{
    int round;
    unsigned credit;

    LOCK();
    /* Uncredited context first: cheap and harmless. */
    {
        unsigned long t[3];
        t[0] = w9xp_ticks_ms();
        t[1] = (unsigned long)w9xp_unix_time();
        t[2] = w9xp_hires_counter();
        w9x_entropy_add(t, sizeof(t), 0);
    }

    w9xp_entropy_os();
    w9xp_entropy_system();

    /* Timer jitter is the fallback that always exists; keep sampling until
     * the pool is credited or we give up (e.g. a perfectly regular emulator
     * clock that yields no credit at all). */
    for (round = 0; round < 8 && g_credit < 2 * W9X_ENTROPY_MIN_BITS; round++)
        w9xp_entropy_jitter(512);

    credit = g_credit;
    UNLOCK();
    return credit;
}

/* Produce output from the current state regardless of credit. */
static void extract_raw(unsigned char *out, size_t len)
{
    unsigned char hdr[9], block[W9X_SHA256_LEN];
    unsigned long i = 0;
    w9x_sha256_ctx c;

    while (len > 0) {
        size_t n = len < sizeof(block) ? len : sizeof(block);
        hdr[0] = 'O';
        put_u32(hdr + 1, g_counter);
        put_u32(hdr + 5, i++);
        w9x_sha256_init(&c);
        w9x_sha256_update(&c, hdr, 1);
        w9x_sha256_update(&c, g_state, sizeof(g_state));
        w9x_sha256_update(&c, hdr + 1, 8);
        w9x_sha256_final(&c, block);
        memcpy(out, block, n);
        out += n; len -= n;
    }

    /* Ratchet: earlier outputs cannot be recomputed from the new state. */
    hdr[0] = 'R';
    put_u32(hdr + 1, g_counter);
    w9x_sha256_init(&c);
    w9x_sha256_update(&c, hdr, 1);
    w9x_sha256_update(&c, g_state, sizeof(g_state));
    w9x_sha256_update(&c, hdr + 1, 4);
    w9x_sha256_final(&c, g_state);
    g_counter++;
    memset(block, 0, sizeof(block));
}

int w9x_entropy_extract(unsigned char *out, size_t len)
{
    int r = -1;
    LOCK();
    if (g_credit < W9X_ENTROPY_MIN_BITS)
        w9x_entropy_gather();
    if (g_credit >= W9X_ENTROPY_MIN_BITS) {
        extract_raw(out, len);
        r = 0;
    }
    UNLOCK();
    return r;
}

static int write_seed(const char *path)
{
    unsigned char buf[W9X_SEEDFILE_LEN];
    FILE *f;
    int ok;

    extract_raw(buf, sizeof(buf));
    f = fopen(path, "wb");
    if (f == NULL) { memset(buf, 0, sizeof(buf)); return -1; }
    ok = fwrite(buf, 1, sizeof(buf), f) == sizeof(buf);
    if (fclose(f) != 0) ok = 0;
    memset(buf, 0, sizeof(buf));
    return ok ? 0 : -1;
}

int w9x_entropy_save_seedfile(const char *path)
{
    int r = -1;
    if (path == NULL) return -1;
    LOCK();
    /* Only persist a pool that has actually been filled. */
    if (g_credit >= W9X_ENTROPY_MIN_BITS) r = write_seed(path);
    UNLOCK();
    return r;
}

int w9x_entropy_load_seedfile(const char *path)
{
    unsigned char buf[W9X_SEEDFILE_LEN + 1];
    size_t n;
    FILE *f;

    if (path == NULL) return -1;
    f = fopen(path, "rb");
    if (f == NULL) return -1;
    n = fread(buf, 1, sizeof(buf), f);
    fclose(f);

    LOCK();
    /* Mix whatever is there, but only credit a well-formed file, and never
     * more than half its size. */
    w9x_entropy_add(buf, n, n == W9X_SEEDFILE_LEN ? 128u : 0u);
    memset(buf, 0, sizeof(buf));

    /* Replace the file immediately (with output derived from the new pool
     * state) so a crash before shutdown can never make two runs start from
     * the same seed. */
    write_seed(path);
    UNLOCK();
    return n == W9X_SEEDFILE_LEN ? 0 : -1;
}

void w9x_entropy_add_event(unsigned long a, unsigned long b, unsigned long c)
{
    unsigned long rec[5];
    unsigned long now = w9xp_hires_counter();
    unsigned bits = 0;

    LOCK();
    rec[0] = a; rec[1] = b; rec[2] = c;
    rec[3] = now; rec[4] = w9xp_ticks_ms();

    if (now != g_last_event_tick) {
        g_event_accum++;
        if (g_event_accum >= 8) { bits = 1; g_event_accum = 0; }
    }
    g_last_event_tick = now;
    w9x_entropy_add(rec, sizeof(rec), bits);
    UNLOCK();
}

/* ---- wolfSSL hook -------------------------------------------------------
 * Named in config/user_settings.h as CUSTOM_RAND_GENERATE_SEED. wolfSSL calls
 * it whenever its Hash-DRBG needs (re)seeding. Returning non-zero makes
 * wolfSSL fail closed rather than run on a weak seed. */
int w9xtls_rng_seed(unsigned char *output, unsigned int sz)
{
    return w9x_entropy_extract(output, (size_t)sz) == 0 ? 0 : -1;
}
