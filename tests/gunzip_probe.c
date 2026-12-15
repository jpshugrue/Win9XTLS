/*
 * gunzip_probe.c -- decode gzip from stdin with w9x_gunzip, for
 * tests/test_gunzip.py. Feeds the input in pseudo-random pieces (1 byte to
 * 4 KB) so header and trailer fields get split at every possible point.
 * Usage: gunzip_probe [LIMIT] [SEED] < in.gz > out ; exit code = -error.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include "w9x_gunzip.h"

static int out(void *user, const char *data, int len)
{
    (void)user;
    fwrite(data, 1, (size_t)len, stdout);
    return 0;
}

int main(int argc, char **argv)
{
    static unsigned char buf[1 << 20];
    unsigned long limit = argc > 1 ? strtoul(argv[1], NULL, 10) : 0;
    unsigned long seed = argc > 2 ? strtoul(argv[2], NULL, 10) : 1;
    size_t n = fread(buf, 1, sizeof(buf), stdin), pos = 0;
    w9x_gunzip *g = w9xgz_new(limit, out, NULL);
    int rc = W9XGZ_OK;

    if (g == NULL) return 99;
    while (pos < n && rc == W9XGZ_OK) {
        size_t piece;
        seed = seed * 1103515245UL + 12345UL;
        piece = 1 + (size_t)((seed >> 8) % (seed & 1 ? 4096 : 7));
        if (piece > n - pos) piece = n - pos;
        rc = w9xgz_feed(g, buf + pos, piece);
        pos += piece;
    }
    if (rc == W9XGZ_OK) rc = w9xgz_finish(g);
    fflush(stdout);
    w9xgz_free(g);
    return -rc;
}
