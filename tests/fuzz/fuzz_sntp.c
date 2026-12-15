/*
 * fuzz_sntp.c -- fuzz the SNTP reply check (w9x_sntp.c), which decides
 * whether a time server's answer is used for certificate checks.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "w9x_sntp.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned char tx[8];
    long t = 0;
    int n = (int)(size > 4096 ? 4096 : size);
    /* Once with a matching echo, so the checks after it run, once without. */
    if (size >= 32) {
        memcpy(tx, data + 24, 8);
        w9xsntp_parse_reply(data, n, tx, &t);
    }
    memset(tx, 0x5A, sizeof(tx));
    w9xsntp_parse_reply(data, n, tx, &t);
    return 0;
}
