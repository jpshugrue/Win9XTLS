/*
 * fuzz_pem.c -- fuzz the PEM/base64 certificate reader (w9x_pem.c), which
 * parses ROOTS.PEM and --ca files.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include "w9x_pem.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned char der[4096];
    unsigned char *small;
    size_t pos = 0;
    int guard = 0;

    while (pos < size && guard++ < 1000) {
        size_t before = pos;
        long n = w9x_pem_next_cert((const char *)data, size, &pos, der, sizeof(der));
        if (n == 0 || pos <= before) break;     /* done, or no progress */
    }
    /* A deliberately tiny output buffer must not be overrun. */
    small = (unsigned char *)malloc(7);
    if (small) {
        w9x_base64_decode((const char *)data, size, small, 7);
        free(small);
    }
    return 0;
}
