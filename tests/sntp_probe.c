/* sntp_probe.c -- tiny driver for tests/test_sntp.py.
 * SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>
#include <stdlib.h>
#include "w9x_sntp.h"

int main(int argc, char **argv)
{
    long srv = 0, off = 0;
    int rc;
    if (argc < 3) { fprintf(stderr, "usage: sntp_probe HOST PORT\n"); return 2; }
    rc = w9xsntp_query(argv[1], (unsigned short)atoi(argv[2]), 1500, &srv, &off);
    printf("%d %ld %ld\n", rc, srv, off);
    return 0;
}
