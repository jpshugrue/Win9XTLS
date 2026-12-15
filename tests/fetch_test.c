/*
 * fetch_test.c -- native tests for w9xtls_fetch_mem / w9xtls_fetch_file
 * against tests/https_server.py. Usage: fetch_test CA.pem PORT
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "w9xtls.h"
#include <sys/time.h>

static unsigned long w9xp_ticks_ms_for_test(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (unsigned long)tv.tv_sec * 1000UL + (unsigned long)tv.tv_usec / 1000UL;
}

static int pass, fail;
static w9xtls_ctx *ctx;
static unsigned port;

static void ok(int cond, const char *what, int rc)
{
    if (cond) { pass++; printf("ok   - %s\n", what); }
    else {
        fail++;
        printf("FAIL - %s (rc %d %s: %s)\n", what, rc, w9xtls_strerror(rc),
               w9xtls_last_error_detail());
    }
}

static int mem(const char *path, char *buf, long cap, long *len, int *st)
{
    char url[256];
    sprintf(url, "https://localhost:%u%s", port, path);
    return w9xtls_fetch_mem(ctx, url, NULL, buf, cap, len, st);
}

int main(int argc, char **argv)
{
    static char buf[4096];
    static const char hello[] = "Win9XTLS says hello over TLS\n";
    const char *redirs[] = { "/redir-rel", "/redir-dot", "/redir-abs",
                             "/redir-proto", "/redir-chain" };
    char url[256], what[128];
    w9xtls_options opt;
    long len;
    int st, rc, i;

    if (argc != 3) { fprintf(stderr, "usage: fetch_test CA PORT\n"); return 2; }
    port = (unsigned)atoi(argv[2]);
    if (w9xtls_global_init(NULL) != W9XTLS_OK) return 2;
    w9xtls_options_default(&opt);
    opt.no_builtin_cas = 1;
    ctx = w9xtls_ctx_new(&opt);
    if (ctx == NULL || w9xtls_ctx_add_ca_file(ctx, argv[1]) < 1) return 2;

    ok(w9xtls_abi_version() == W9XTLS_ABI_VERSION, "ABI version", 0);

    memset(buf, 'x', sizeof(buf));
    rc = mem("/hello", buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_OK && st == 200 && len == (long)strlen(hello) &&
       strcmp(buf, hello) == 0, "fetch_mem: body, status, NUL terminator", rc);

    rc = mem("/chunked", buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_OK && st == 200 && strstr(buf, "chunked transfer") != NULL,
       "fetch_mem: chunked body", rc);

    rc = mem("/missing", buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_OK && st == 404, "fetch_mem: HTTP 404 is a status, not an error", rc);

    rc = mem("/big", buf, 1000, &len, &st);
    ok(rc == W9XTLS_ERR_BUFFER && len == 1048576L && st == 200 &&
       strcmp(w9xtls_last_error_detail(), "body is 1048576 bytes, buffer holds 1000") == 0,
       "fetch_mem: too small for Content-Length body -> ERR_BUFFER + size", rc);

    memset(buf, 0, sizeof(buf));
    rc = mem("/chunked", buf, 10, &len, &st);
    ok(rc == W9XTLS_ERR_BUFFER && len == 44 && memcmp(buf, "chunked tr", 10) == 0 &&
       buf[10] == 0, "fetch_mem: too small for chunked body -> prefix + size", rc);

    rc = mem("/hello", buf, (long)strlen(hello), &len, &st);
    ok(rc == W9XTLS_OK && len == (long)strlen(hello),
       "fetch_mem: exact-size buffer (no room for NUL) is fine", rc);

    for (i = 0; i < 5; i++) {
        rc = mem(redirs[i], buf, sizeof(buf), &len, &st);
        sprintf(what, "follows %s", redirs[i]);
        ok(rc == W9XTLS_OK && st == 200 && strcmp(buf, hello) == 0, what, rc);
    }
    rc = mem("/redir-http", buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_ERR_REDIRECT, "refuses a redirect to http://", rc);
    rc = mem("/redir-loop", buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_ERR_REDIRECT, "stops a redirect loop", rc);

    rc = w9xtls_fetch_mem(ctx, "http://localhost/hello", NULL, buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_ERR_URL, "http:// URL rejected", rc);
    rc = w9xtls_fetch_mem(ctx, "not a url", NULL, buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_ERR_URL, "garbage URL rejected", rc);
    sprintf(url, "https://127.0.0.1:%u/hello", port);
    rc = w9xtls_fetch_mem(ctx, url, NULL, buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_ERR_VERIFY, "wrong host name -> ERR_VERIFY", rc);

    /* extra headers reach the server (echo does POST only, so use UA via 404 path) */
    sprintf(url, "https://localhost:%u/big", port);
    remove("fetch_big.bin");
    rc = w9xtls_fetch_file(ctx, url, "User-Agent: fetch_test\r\n", "fetch_big.bin", &len, &st);
    {
        FILE *f = fopen("fetch_big.bin", "rb");
        long n = 0, bad = 0; int c;
        while (f && (c = getc(f)) != EOF) {
            if (c != (int)(((n * 7) + (n >> 8)) & 0xFF)) bad++;
            n++;
        }
        if (f) fclose(f);
        ok(rc == W9XTLS_OK && st == 200 && len == 1048576L && n == 1048576L && bad == 0,
           "fetch_file: 1 MiB, byte-exact", rc);
    }
    sprintf(url, "https://localhost:%u/redir-rel", port);
    rc = w9xtls_fetch_file(ctx, url, NULL, "fetch_hello.txt", &len, &st);
    {
        FILE *f = fopen("fetch_hello.txt", "rb");
        size_t n = f ? fread(buf, 1, sizeof(buf), f) : 0;
        if (f) fclose(f);
        ok(rc == W9XTLS_OK && n == strlen(hello) && memcmp(buf, hello, n) == 0,
           "fetch_file: redirect body not written, final body is", rc);
    }
    rc = w9xtls_fetch_file(ctx, url, NULL, "no/such/dir/x.bin", &len, &st);
    ok(rc == W9XTLS_ERR_FILE, "fetch_file: unwritable path -> ERR_FILE", rc);
    sprintf(url, "https://localhost:%u/redir-http", port);
    remove("fetch_none.bin");
    rc = w9xtls_fetch_file(ctx, url, NULL, "fetch_none.bin", &len, &st);
    {
        FILE *f = fopen("fetch_none.bin", "rb");
        ok(rc == W9XTLS_ERR_REDIRECT && f == NULL, "fetch_file: no file left after an error", rc);
        if (f) fclose(f);
    }

    /* gzip: asked for by default and decompressed; CRC checked. */
    {
        static char big[1100000];
        const long plain_len = 1300L * 29;    /* GZ_TEXT in https_server.py */
        rc = mem("/gz", big, sizeof(big), &len, &st);
        ok(rc == W9XTLS_OK && len == plain_len && memcmp(big, "Win9XTLS gzip test line 0000\n", 29) == 0 &&
           memcmp(big + plain_len - 29, "Win9XTLS gzip test line 1299\n", 29) == 0,
           "gzip response is decompressed (fetch_mem)", rc);
        rc = mem("/gz-bad", big, sizeof(big), &len, &st);
        ok(rc == W9XTLS_ERR_HTTP && strstr(w9xtls_last_error_detail(), "gzip"),
           "gzip with a wrong CRC-32 is an error", rc);
        rc = mem("/gz", buf, 1000, &len, &st);
        ok(rc == W9XTLS_ERR_BUFFER && len == plain_len,
           "too-small buffer reports the decompressed size", rc);
        rc = mem("/gz-big", big, sizeof(big), &len, &st);
        ok(rc == W9XTLS_OK && len == plain_len * 20, "larger gzip body (760 KB)", rc);

        sprintf(url, "https://localhost:%u/gz", port);
        remove("fetch_gz.txt");
        rc = w9xtls_fetch_file(ctx, url, NULL, "fetch_gz.txt", &len, &st);
        {
            FILE *f = fopen("fetch_gz.txt", "rb");
            long n = 0;
            if (f) { fseek(f, 0, SEEK_END); n = ftell(f); fclose(f); }
            ok(rc == W9XTLS_OK && len == plain_len && n == plain_len,
               "gzip response is decompressed (fetch_file)", rc);
        }

        rc = w9xtls_fetch_mem(ctx, url, "Accept-Encoding: gzip\r\n", big, sizeof(big), &len, &st);
        ok(rc == W9XTLS_OK && len > 0 && len < plain_len &&
           (unsigned char)big[0] == 0x1F && (unsigned char)big[1] == 0x8B,
           "caller's own Accept-Encoding: body returned as sent", rc);

        w9xtls_ctx_set_gzip(ctx, 0);
        rc = mem("/gz", big, sizeof(big), &len, &st);
        ok(rc == W9XTLS_OK && len == plain_len, "gzip off: server sends plain text", rc);
        w9xtls_ctx_set_gzip(ctx, 1);
    }

    /* Keep-alive: repeat fetches to the same host share one connection. */
    {
        long before, after;
        rc = mem("/conns", buf, sizeof(buf), &len, &st);
        before = atol(buf);
        mem("/hello", buf, sizeof(buf), &len, &st);
        mem("/chunked", buf, sizeof(buf), &len, &st);
        mem("/redir-chain", buf, sizeof(buf), &len, &st);
        rc = mem("/conns", buf, sizeof(buf), &len, &st);
        after = atol(buf);
        ok(rc == W9XTLS_OK && after == before,
           "keep-alive: 4 fetches (one with 2 redirects) reuse one connection", rc);

        /* The server closes the idle connection: the next fetch notices and
         * makes a new one without failing. */
        mem("/bye", buf, sizeof(buf), &len, &st);
        rc = mem("/hello", buf, sizeof(buf), &len, &st);
        ok(rc == W9XTLS_OK && st == 200 && strcmp(buf, hello) == 0,
           "keep-alive: a connection the server closed is replaced", rc);

        w9xtls_ctx_set_keepalive(ctx, 0);
        rc = mem("/conns", buf, sizeof(buf), &len, &st);
        before = atol(buf);
        mem("/hello", buf, sizeof(buf), &len, &st);
        mem("/hello", buf, sizeof(buf), &len, &st);
        rc = mem("/conns", buf, sizeof(buf), &len, &st);
        after = atol(buf);
        ok(rc == W9XTLS_OK && after == before + 3,
           "keep-alive off: one connection per fetch", rc);
        w9xtls_ctx_set_keepalive(ctx, W9XTLS_POOL_SLOTS);
    }

    /* Overall deadline: /slow sends one byte every 200 ms, so every read
     * succeeds and only the deadline can stop it. */
    {
        unsigned long t0 = w9xp_ticks_ms_for_test();
        w9xtls_ctx_set_deadline(ctx, 1500);
        rc = mem("/slow", buf, sizeof(buf), &len, &st);
        t0 = w9xp_ticks_ms_for_test() - t0;
        ok(rc == W9XTLS_ERR_TIMEOUT && strstr(w9xtls_last_error_detail(), "deadline") &&
           t0 >= 1400 && t0 < 4000, "deadline stops a slow download", rc);
        rc = mem("/redir-chain", buf, sizeof(buf), &len, &st);
        ok(rc == W9XTLS_OK && strcmp(buf, hello) == 0,
           "fast fetches (with redirects) finish within the deadline", rc);
        w9xtls_ctx_set_deadline(ctx, 0);
    }

    /* ROOTS.PEM next to the program. */
    {
        char path[512];
        FILE *in, *out;
        w9xtls_ctx *c2;
        int n, ch;
        w9xtls_options o2;
        strcpy(path, argv[0]);
        if (strrchr(path, '/')) strrchr(path, '/')[1] = '\0'; else strcpy(path, "./");
        strcat(path, "ROOTS.PEM");
        in = fopen(argv[1], "rb");
        out = fopen(path, "wb");
        while (in && out && (ch = getc(in)) != EOF) putc(ch, out);
        if (in) fclose(in);
        if (out) fclose(out);
        w9xtls_options_default(&o2);
        o2.no_builtin_cas = 1;
        c2 = w9xtls_ctx_new(&o2);
        n = w9xtls_ctx_add_local_cas(c2);
        sprintf(url, "https://localhost:%u/hello", port);
        rc = w9xtls_fetch_mem(c2, url, NULL, buf, sizeof(buf), &len, &st);
        ok(n == 1 && rc == W9XTLS_OK && st == 200, "ROOTS.PEM next to the program is trusted", rc);
        w9xtls_ctx_free(c2);
        remove(path);
        c2 = w9xtls_ctx_new(&o2);
        n = w9xtls_ctx_add_local_cas(c2);
        rc = w9xtls_fetch_mem(c2, url, NULL, buf, sizeof(buf), &len, &st);
        ok(n == 0 && rc == W9XTLS_ERR_VERIFY, "without ROOTS.PEM: nothing added, not trusted", rc);
        w9xtls_ctx_free(c2);
        out = fopen(path, "wb");
        if (out) { fputs("not a certificate\n", out); fclose(out); }
        c2 = w9xtls_ctx_new(&o2);
        n = w9xtls_ctx_add_local_cas(c2);
        ok(n < 0, "an unusable ROOTS.PEM is reported", n);
        w9xtls_ctx_free(c2);
        remove(path);
    }

    /* Init/cleanup are counted: a second component's cleanup must not shut
     * the library down under the first. */
    rc = w9xtls_global_init(NULL);
    ok(rc == W9XTLS_OK, "second w9xtls_global_init is accepted", rc);
    w9xtls_global_cleanup();
    rc = mem("/hello", buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_OK && st == 200, "library still works after the second cleanup", rc);

    w9xtls_ctx_free(ctx);
    w9xtls_global_cleanup();
    ctx = w9xtls_ctx_new(NULL);
    ok(ctx == NULL, "the last cleanup shuts the library down", 0);
    if (ctx) w9xtls_ctx_free(ctx);
    printf("fetch tests: %d passed, %d failed\n", pass, fail);
    return fail ? 1 : 0;
}
