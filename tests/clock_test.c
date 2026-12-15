/*
 * clock_test.c -- the SNTP clock fallback, natively.
 * Run with W9XTLS_TEST_CLOCK_SKEW set so the "PC clock" is years off.
 * Usage: clock_test CA.pem HTTPS_PORT GOOD_SNTP_PORT ANCIENT_SNTP_PORT
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "w9xtls.h"

static int pass, fail;

static void ok(int cond, const char *what, int rc)
{
    if (cond) { pass++; printf("ok   - %s\n", what); }
    else {
        fail++;
        printf("FAIL - %s (rc %d %s: %s)\n", what, rc, w9xtls_strerror(rc),
               w9xtls_last_error_detail());
    }
}

int main(int argc, char **argv)
{
    char url[128], good[64], ancient[64], buf[512];
    w9xtls_options opt;
    w9xtls_ctx *ctx;
    long len, off, skew;
    int st, rc;

    if (argc != 5) { fprintf(stderr, "usage: clock_test CA PORT GOOD ANCIENT\n"); return 2; }
    skew = getenv("W9XTLS_TEST_CLOCK_SKEW") ? atol(getenv("W9XTLS_TEST_CLOCK_SKEW")) : 0;
    sprintf(url, "https://localhost:%s/hello", argv[2]);
    sprintf(good, "127.0.0.1:%s", argv[3]);
    sprintf(ancient, "127.0.0.1:%s", argv[4]);
    if (w9xtls_global_init(NULL) != W9XTLS_OK) return 2;
    w9xtls_options_default(&opt);
    opt.no_builtin_cas = 1;
    opt.no_resumption = 1;          /* every fetch checks the certificate */
    ctx = w9xtls_ctx_new(&opt);
    if (ctx == NULL || w9xtls_ctx_add_ca_file(ctx, argv[1]) < 1) return 2;
    w9xtls_ctx_set_keepalive(ctx, 0);   /* likewise: no reused connections */

    rc = w9xtls_fetch_mem(ctx, url, NULL, buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_ERR_CLOCK, "wrong PC clock: certificate date error by default", rc);

    w9xtls_set_clock_mode(W9XTLS_CLOCK_AUTO, ancient);
    rc = w9xtls_fetch_mem(ctx, url, NULL, buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_ERR_CLOCK && strstr(w9xtls_last_error_detail(), "refused") &&
       w9xtls_clock_offset() == 0,
       "SNTP time before the library's build date is refused", rc);

    w9xtls_set_clock_mode(W9XTLS_CLOCK_AUTO, good);
    rc = w9xtls_fetch_mem(ctx, url, NULL, buf, sizeof(buf), &len, &st);
    off = w9xtls_clock_offset();
    ok(rc == W9XTLS_OK && st == 200 && labs(off + skew) < 10,
       "automatic mode: SNTP corrects the clock and the fetch succeeds", rc);
    rc = w9xtls_fetch_mem(ctx, url, NULL, buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_OK, "the correction stays in effect", rc);

    w9xtls_set_clock_mode(W9XTLS_CLOCK_SYSTEM, NULL);
    rc = w9xtls_fetch_mem(ctx, url, NULL, buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_ERR_CLOCK && w9xtls_clock_offset() == 0,
       "back to the PC clock: correction dropped", rc);

    rc = w9xtls_sync_clock(good, &off);
    ok(rc == W9XTLS_OK && labs(off + skew) < 10, "w9xtls_sync_clock reports the error", rc);
    rc = w9xtls_fetch_mem(ctx, url, NULL, buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_OK, "explicit sync: fetch succeeds", rc);

    rc = w9xtls_sync_clock(ancient, &off);
    ok(rc == W9XTLS_ERR_TIME && labs(w9xtls_clock_offset() + skew) < 10,
       "a refused SNTP answer keeps the previous correction", rc);

    rc = w9xtls_set_clock_mode(7, NULL);
    ok(rc == W9XTLS_ERR_ARG, "unknown clock mode rejected", rc);

    w9xtls_ctx_free(ctx);
    w9xtls_global_cleanup();
    printf("clock tests: %d passed, %d failed\n", pass, fail);
    return fail ? 1 : 0;
}
