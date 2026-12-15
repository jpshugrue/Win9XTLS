/*
 * fuzz_gunzip.c -- fuzz the streaming gzip decoder (w9x_gunzip.c + miniz),
 * which decompresses whatever a server sends.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The first byte picks how the input is split into pieces.
 */
#include <stddef.h>
#include <stdint.h>
#include "w9x_gunzip.h"

static int sink(void *user, const char *data, int len)
{
    volatile unsigned sum = 0;
    int i;
    (void)user;
    for (i = 0; i < len; i++) sum += (unsigned char)data[i];
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    w9x_gunzip *g;
    size_t pos = 1, step;
    if (size < 1) return 0;
    step = (size_t)(data[0] % 64) + 1;
    g = w9xgz_new(4UL << 20, sink, NULL);     /* 4 MB: bombs stop quickly */
    if (g == NULL) return 0;
    while (pos < size) {
        size_t n = size - pos < step ? size - pos : step;
        if (w9xgz_feed(g, data + pos, n) != W9XGZ_OK) break;
        pos += n;
    }
    w9xgz_finish(g);
    w9xgz_free(g);
    return 0;
}
