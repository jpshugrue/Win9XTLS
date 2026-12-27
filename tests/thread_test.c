/*
 * thread_test.c -- several threads sharing one context, against
 * tests/https_server.py. Usage: thread_test CA.pem PORT
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Eight threads each make a mix of requests through one w9xtls_ctx, so the
 * session cache, the keep-alive pool, the entropy pool and wolfSSL's shared
 * state are all used from several threads at once. One request in every
 * round is to a closed port: its error detail must survive the other
 * threads' successful calls (the detail is per thread). Run it under
 * ThreadSanitizer with `make tsan-test` to catch unlocked shared state.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include "w9xtls.h"

#define THREADS 8
#define ROUNDS  6

static w9xtls_ctx *ctx;
static unsigned port;
static int failures[THREADS];

static void url_for(char *url, const char *path)
{
    sprintf(url, "https://localhost:%u%s", port, path);
}

static void *worker(void *arg)
{
    int id = (int)(size_t)arg, r, st;
    char url[128];
    char *buf = (char *)malloc(65536);
    long len;

    if (buf == NULL) { failures[id]++; return NULL; }
    for (r = 0; r < ROUNDS; r++) {
        int rc;

        url_for(url, "/hello");
        rc = w9xtls_fetch_mem(ctx, url, NULL, buf, 65536, &len, &st);
        if (rc != W9XTLS_OK || st != 200 || strstr(buf, "hello") == NULL) {
            printf("FAIL - thread %d: /hello rc %d st %d: %s\n", id, rc, st,
                   w9xtls_last_error_detail());
            failures[id]++;
        }

        url_for(url, (r + id) % 2 ? "/gz" : "/chunked");
        rc = w9xtls_fetch_mem(ctx, url, NULL, buf, 65536, &len, &st);
        if (rc != W9XTLS_OK || st != 200 || len <= 0) {
            printf("FAIL - thread %d: %s rc %d: %s\n", id, url, rc,
                   w9xtls_last_error_detail());
            failures[id]++;
        }

        url_for(url, "/redir-rel");
        rc = w9xtls_fetch_mem(ctx, url, NULL, buf, 65536, &len, &st);
        if (rc != W9XTLS_OK || st != 200) {
            printf("FAIL - thread %d: redirect rc %d: %s\n", id, rc,
                   w9xtls_last_error_detail());
            failures[id]++;
        }

        /* A closed port: the error and its detail belong to this thread. */
        rc = w9xtls_fetch_mem(ctx, "https://localhost:1/", NULL, buf, 65536,
                              &len, &st);
        if (rc == W9XTLS_OK || w9xtls_last_error_detail()[0] == '\0') {
            printf("FAIL - thread %d: closed port rc %d, detail \"%s\"\n", id,
                   rc, w9xtls_last_error_detail());
            failures[id]++;
        }

        if (id == 0 && r == ROUNDS / 2)
            w9xtls_ctx_forget_sessions(ctx);  /* while others use the cache */
    }
    free(buf);
    return NULL;
}

int main(int argc, char **argv)
{
    pthread_t t[THREADS];
    w9xtls_options opt;
    int i, total = 0;

    if (argc != 3) { fprintf(stderr, "usage: thread_test CA PORT\n"); return 2; }
    port = (unsigned)atoi(argv[2]);
    if (w9xtls_global_init(NULL) != W9XTLS_OK) return 2;
    w9xtls_options_default(&opt);
    opt.no_builtin_cas = 1;
    opt.timeout_ms = 20000;
    ctx = w9xtls_ctx_new(&opt);
    if (ctx == NULL || w9xtls_ctx_add_ca_file(ctx, argv[1]) < 1) return 2;

    for (i = 0; i < THREADS; i++)
        if (pthread_create(&t[i], NULL, worker, (void *)(size_t)i) != 0) {
            fprintf(stderr, "pthread_create failed\n");
            return 2;
        }
    for (i = 0; i < THREADS; i++) {
        pthread_join(t[i], NULL);
        total += failures[i];
    }
    w9xtls_ctx_free(ctx);
    w9xtls_global_cleanup();

    if (total == 0) {
        printf("ok   - %d threads x %d rounds on one context\n", THREADS, ROUNDS);
        return 0;
    }
    printf("FAIL - %d failed requests across threads\n", total);
    return 1;
}
