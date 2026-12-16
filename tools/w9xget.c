/*
 * w9xget.c -- command-line HTTPS fetcher and Win9XTLS test harness.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 *   W9XGET [options] URL
 *     -o FILE      write the body to FILE (default: stdout)
 *     -I           HEAD request: print status and headers summary only
 *     -v           verbose: protocol, cipher, where the handshake time went, entropy
 *     -H "K: V"    add a request header (repeatable, max 8)
 *     --tls12      TLS 1.2 only          --tls13   TLS 1.3 only
 *     --ca FILE    trust FILE (PEM or DER) in addition to built-in roots
 *     --ca-only    trust only --ca files (ignore built-in roots and
 *                  ROOTS.PEM; otherwise a ROOTS.PEM next to W9XGET.EXE adds
 *                  roots)
 *     --insecure   do not verify the server (lab use only!)
 *     --seed FILE  entropy seed file (default W9XTLS.RND)
 *     --bench N    perform N handshakes and report timings, no request
 *     --no-resume  always do full handshakes (no TLS session resumption)
 *     --auto-clock if a certificate fails its date check, ask an SNTP server
 *                  for the time and retry (for PCs with a wrong clock)
 *     --sntp SRV   time server for --auto-clock (default pool.ntp.org)
 *     --time [SRV] check the system clock against an SNTP server and exit
 *     --list-cas   list built-in root certificates and exit
 *     --diag-stdout  send diagnostics to stdout (COMMAND.COM cannot
 *                  redirect stderr, so batch files need this)
 *
 * Exit status: 0 success, 1 usage, 2 TLS/connect error, 3 HTTP error,
 * 4 clock check failed or clock off by more than 5 minutes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "w9xtls.h"
#include "w9x_http.h"
#include "w9x_sntp.h"
#include "w9x_entropy.h"
#include "w9xtls_int.h"   /* w9xtls__conn_timing (diagnostics) */
#include "w9x_platform.h"  /* w9xp_ticks_us */
#include "w9x_ca_bundle.h"

#define MAX_HDRS 8

static FILE *g_diag;   /* diagnostics stream: stderr unless --diag-stdout */

static int io_read(void *c, void *buf, int len)
{
    return w9xtls_read((w9xtls_conn *)c, buf, len);
}

static int io_write(void *c, const void *buf, int len)
{
    return w9xtls_write((w9xtls_conn *)c, buf, len);
}

static int body_to_file(void *user, const char *data, int len)
{
    return fwrite(data, 1, (size_t)len, (FILE *)user) == (size_t)len ? 0 : 1;
}

static void usage(void)
{
    fprintf(g_diag,
        "W9XGET %s (wolfSSL %s) - HTTPS for Windows 9x\n"
        "usage: W9XGET [-o FILE] [-I] [-v] [-H \"K: V\"] [--tls12|--tls13]\n"
        "              [--ca FILE] [--ca-only] [--insecure] [--seed FILE]\n"
        "              [--bench N] [--no-resume] [--auto-clock] [--sntp SRV]\n"
        "              [--diag-stdout] URL\n"
        "       W9XGET --time [SERVER]\n"
        "       W9XGET --list-cas\n",
        w9xtls_version(), w9xtls_wolfssl_version());
}

static int do_time(const char *server)
{
    long srv = 0, off = 0;
    int r;
    if (w9xtls_global_init(NULL) != W9XTLS_OK) {
        /* SNTP needs only the network layer, but global_init sets it up. */
        fprintf(g_diag, "init failed: %s\n", w9xtls_last_error_detail());
        return 4;
    }
    r = w9xsntp_query(server, 0, 5000, &srv, &off);
    w9xtls_global_cleanup();
    if (r != W9XSNTP_OK) {
        fprintf(g_diag, "clock check failed: %s\n", w9xsntp_strerror(r));
        return 4;
    }
    printf("server time (unix): %ld\nlocal clock offset: %+ld s (%s)\n",
           srv, off, off > 0 ? "local clock is slow" :
                     off < 0 ? "local clock is fast" : "exact");
    if (off > 300 || off < -300) {
        printf("WARNING: clock is off by more than 5 minutes; certificate\n"
               "checks may fail. Fix the date/time in Control Panel.\n");
        return 4;
    }
    return 0;
}

/* -v: where the connection setup time went. "cpu" is the TLS handshake
 * minus the time spent waiting for the network, i.e. mostly the public-key
 * maths and certificate checks. */
static void print_timing(FILE *f, w9xtls_conn *conn)
{
    w9xtls__timing t;
    w9xtls__conn_timing(conn, &t);
    fprintf(f, "    dns %lu ms, tcp %lu ms, tls %lu ms (cpu %lu, network wait %lu)\n",
            t.dns, t.tcp, t.tls, t.tls > t.wait ? t.tls - t.wait : 0UL, t.wait);
}

int main(int argc, char **argv)
{
    w9xtls_options opt;
    w9xtls_ctx *ctx = NULL;
    w9xtls_conn *conn;
    w9xhttp_io io;
    w9xhttp_response resp;
    const char *url = NULL, *out_path = NULL, *seed = "W9XTLS.RND";
    const char *ca_files[8];
    const char *hdrs[MAX_HDRS];
    char scheme[8], host[256], path[2048], hostport[300];
    char *extra = NULL;
    unsigned short port;
    int i, n_ca = 0, n_hdr = 0, head = 0, verbose = 0, ca_only = 0,
        auto_clock = 0;
    const char *sntp = NULL;
    int bench = 0, err, rc = 0;
    unsigned long t_init;
    FILE *out = stdout;

    g_diag = stderr;
    w9xtls_options_default(&opt);
    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--diag-stdout")) g_diag = stdout;
    }
    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-o") && i + 1 < argc) out_path = argv[++i];
        else if (!strcmp(a, "-I")) head = 1;
        else if (!strcmp(a, "-v")) verbose = 1;
        else if (!strcmp(a, "-H") && i + 1 < argc) {
            if (n_hdr == MAX_HDRS) { fprintf(g_diag, "too many -H\n"); return 1; }
            hdrs[n_hdr++] = argv[++i];
        }
        else if (!strcmp(a, "--tls12")) { opt.min_version = W9XTLS_TLS12; opt.max_version = W9XTLS_TLS12; }
        else if (!strcmp(a, "--tls13")) { opt.min_version = W9XTLS_TLS13; opt.max_version = W9XTLS_TLS13; }
        else if (!strcmp(a, "--ca") && i + 1 < argc) {
            if (n_ca == 8) { fprintf(g_diag, "too many --ca\n"); return 1; }
            ca_files[n_ca++] = argv[++i];
        }
        else if (!strcmp(a, "--ca-only")) ca_only = 1;
        else if (!strcmp(a, "--auto-clock")) auto_clock = 1;
        else if (!strcmp(a, "--sntp") && i + 1 < argc) sntp = argv[++i];
        else if (!strcmp(a, "--insecure")) opt.insecure_no_verify = 1;
        else if (!strcmp(a, "--no-resume")) opt.no_resumption = 1;
        else if (!strcmp(a, "--seed") && i + 1 < argc) seed = argv[++i];
        else if (!strcmp(a, "--bench") && i + 1 < argc) bench = atoi(argv[++i]);
        else if (!strcmp(a, "--time"))
            return do_time(i + 1 < argc ? argv[i + 1] : NULL);
        else if (!strcmp(a, "--diag-stdout")) { /* handled above */ }
        else if (!strcmp(a, "--list-cas")) {
            unsigned k;
            printf("%u built-in roots (generated %s):\n",
                   w9x_ca_bundle_count, w9x_ca_bundle_generated);
            for (k = 0; k < w9x_ca_bundle_count; k++)
                printf("  %s\n", w9x_ca_bundle_name[k]);
            return 0;
        }
        else if (a[0] == '-' ) { usage(); return 1; }
        else url = a;
    }
    if (url == NULL) { usage(); return 1; }
    if (w9xhttp_parse_url(url, scheme, sizeof(scheme), host, sizeof(host),
                          &port, path, sizeof(path)) != 0 ||
        strcmp(scheme, "https") != 0) {
        fprintf(g_diag, "only https:// URLs are supported\n");
        return 1;
    }
    opt.no_builtin_cas = ca_only;
    opt.alpn = "http/1.1";

    t_init = w9xp_ticks_us();
    err = w9xtls_global_init(seed);
    t_init = (w9xp_ticks_us() - t_init) / 1000UL;
    if (err != W9XTLS_OK) {
        fprintf(g_diag, "init: %s (%s)\n", w9xtls_strerror(err),
                w9xtls_last_error_detail());
        return 2;
    }
    if (verbose)
        fprintf(g_diag, "* Win9XTLS %s, wolfSSL %s, entropy %u bits (init %lu ms), "
                "%u built-in roots\n", w9xtls_version(), w9xtls_wolfssl_version(),
                w9x_entropy_bits(), t_init, w9xtls_builtin_ca_count());

    ctx = w9xtls_ctx_new(&opt);
    if (ctx == NULL) {
        fprintf(g_diag, "context: %s\n", w9xtls_last_error_detail());
        w9xtls_global_cleanup();
        return 2;
    }
    if (auto_clock) w9xtls_set_clock_mode(W9XTLS_CLOCK_AUTO, sntp);
    if (!ca_only) {
        int r = w9xtls_ctx_add_local_cas(ctx);
        if (r < 0) {
            fprintf(g_diag, "ROOTS.PEM: %s (%s)\n", w9xtls_strerror(r),
                    w9xtls_last_error_detail());
            rc = 2; goto done;
        }
        if (verbose && r > 0) fprintf(g_diag, "* %d extra root(s) from ROOTS.PEM\n", r);
    }
    for (i = 0; i < n_ca; i++) {
        int r = w9xtls_ctx_add_ca_file(ctx, ca_files[i]);
        if (r < 0) {
            fprintf(g_diag, "--ca %s: %s (%s)\n", ca_files[i],
                    w9xtls_strerror(r), w9xtls_last_error_detail());
            rc = 2; goto done;
        }
        if (verbose) fprintf(g_diag, "* loaded %d CA cert(s) from %s\n", r, ca_files[i]);
    }

    if (bench > 0) {
        unsigned long total = 0, best = 0xFFFFFFFFUL, worst = 0;
        unsigned long full_total = 0, res_total = 0;
        int k, n_res = 0;
        for (k = 0; k < bench; k++) {
            unsigned long ms;
            conn = w9xtls_connect(ctx, host, port, &err);
            if (conn == NULL) {
                fprintf(g_diag, "handshake %d: %s (%s)\n", k + 1,
                        w9xtls_strerror(err), w9xtls_last_error_detail());
                rc = 2; goto done;
            }
            ms = w9xtls_conn_handshake_ms(conn);
            printf("handshake %d: %lu ms  %s  %s%s\n", k + 1, ms,
                   w9xtls_conn_version(conn), w9xtls_conn_cipher(conn),
                   w9xtls_conn_resumed(conn) ? "  resumed" : "");
            if (verbose) print_timing(stdout, conn);
            total += ms;
            if (w9xtls_conn_resumed(conn)) { n_res++; res_total += ms; }
            else full_total += ms;
            if (ms < best) best = ms;
            if (ms > worst) worst = ms;
            w9xtls_close(conn);
        }
        printf("avg %lu ms, best %lu ms, worst %lu ms over %d handshakes\n",
               total / (unsigned long)bench, best, worst, bench);
        if (n_res > 0 && n_res < bench)
            printf("full handshakes: %d, avg %lu ms; resumed: %d, avg %lu ms\n",
                   bench - n_res, full_total / (unsigned long)(bench - n_res),
                   n_res, res_total / (unsigned long)n_res);
        else if (n_res == 0 && bench > 1 && !opt.no_resumption)
            printf("no handshake was resumed (server did not offer a session)\n");
        goto done;
    }

    conn = w9xtls_connect(ctx, host, port, &err);
    if (conn == NULL) {
        fprintf(g_diag, "connect %s:%u: %s\n  %s\n", host, (unsigned)port,
                w9xtls_strerror(err), w9xtls_last_error_detail());
        rc = 2; goto done;
    }
    if (verbose) {
        fprintf(g_diag, "* %s %s, handshake %lu ms%s\n", w9xtls_conn_version(conn),
                w9xtls_conn_cipher(conn), w9xtls_conn_handshake_ms(conn),
                w9xtls_conn_resumed(conn) ? " (resumed)" : "");
        print_timing(g_diag, conn);
    }
    if (verbose && w9xtls_clock_offset() != 0)
        fprintf(g_diag, "* this PC's clock is off by %+ld s; using SNTP time for "
                "certificate checks\n", w9xtls_clock_offset());

    /* Extra headers: -H values plus Connection: close. */
    {
        size_t need = 32;
        for (i = 0; i < n_hdr; i++) need += strlen(hdrs[i]) + 2;
        extra = (char *)malloc(need);
        if (extra == NULL) { w9xtls_close(conn); rc = 2; goto done; }
        extra[0] = '\0';
        for (i = 0; i < n_hdr; i++) { strcat(extra, hdrs[i]); strcat(extra, "\r\n"); }
        strcat(extra, "Connection: close\r\n");
    }
    if (port == 443) strcpy(hostport, host);
    else sprintf(hostport, "%s:%u", host, (unsigned)port);

    if (out_path && !head) {
        out = fopen(out_path, "wb");
        if (out == NULL) { perror(out_path); w9xtls_close(conn); rc = 3; goto done; }
    }

    io.read = io_read; io.write = io_write; io.ctx = conn;
    err = w9xhttp_request(&io, head ? "HEAD" : "GET", hostport, path, extra,
                          &resp, head ? NULL : body_to_file, out);
    w9xtls_close(conn);
    if (out != stdout) fclose(out);

    if (err != W9XHTTP_OK) {
        fprintf(g_diag, "HTTP: %s\n", w9xhttp_strerror(err));
        rc = 3; goto done;
    }
    if (head || verbose) {
        fprintf(head ? stdout : g_diag,
                "%sHTTP/1.%d %d %s\n%scontent-type: %s\n%scontent-length: %ld\n",
                head ? "" : "* ", resp.http_minor, resp.status, resp.reason,
                head ? "" : "* ", resp.content_type,
                head ? "" : "* ", resp.content_length);
        if (resp.location[0])
            fprintf(head ? stdout : g_diag, "%slocation: %s\n",
                    head ? "" : "* ", resp.location);
        if (!head) fprintf(g_diag, "* %ld body bytes\n", resp.body_bytes);
    }
    if (resp.status >= 400) rc = 3;

done:
    free(extra);
    w9xtls_ctx_free(ctx);
    w9xtls_global_cleanup();
    return rc;
}
