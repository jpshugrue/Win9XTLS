/*
 * w9x_fetch.c -- one-call HTTPS GET into memory or a file.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Built on w9xtls_connect() and the w9x_http client. Each call uses its
 * own connection ("Connection: close"); the context's session cache makes
 * repeat calls to a host resume instead of doing a full handshake.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "w9xtls.h"
#include "w9xtls_int.h"
#include "w9x_http.h"
#include "w9x_platform.h"
#include "w9x_gunzip.h"

#define MAX_REDIRECTS 5
#define URL_CAP       2048
#define HOST_CAP      256
#define PATH_CAP      2048

/* How much a gzip body may expand to. In memory mode, decompression past
 * the buffer only counts bytes (to report the size), up to this limit. */
#define GZ_MEM_COUNT_LIMIT  (64UL * 1024 * 1024)
#define GZ_FILE_LIMIT       0x7FFFFFFFUL

/* Where the body goes. Only the final (non-redirect) response is kept. */
typedef struct sink {
    /* memory */
    char *buf;
    long  cap;
    long  stored;
    /* file */
    const char *path;
    FILE *fp;
    /* both */
    long  total;        /* body bytes seen, or the announced length         */
    int   discard;      /* this response is a redirect: ignore its body     */
    int   err;          /* W9XTLS_ERR_* that made us abort, 0 if none       */
    /* gzip */
    int   want_gzip;    /* we sent Accept-Encoding: gzip                    */
    w9x_gunzip *gz;     /* decoder for this response, or NULL               */
} sink;

/* Store or write decompressed (or plain) body bytes. */
static int deliver(void *user, const char *data, int len)
{
    sink *k = (sink *)user;
    k->total += len;
    if (k->buf != NULL) {
        long room = k->cap - k->stored;
        long n = len < room ? len : room;
        if (n > 0) {
            memcpy(k->buf + k->stored, data, (size_t)n);
            k->stored += n;
        }
        /* Past the end: keep counting so the caller learns the size. */
    }
    if (k->fp != NULL && fwrite(data, 1, (size_t)len, k->fp) != (size_t)len) {
        w9xtls__set_detail("write failed", k->path);
        k->err = W9XTLS_ERR_FILE;
        return 1;
    }
    return 0;
}

static int has_token(const char *list, const char *token)
{
    size_t n = strlen(token);
    for (; *list; list++) {
        size_t i;
        for (i = 0; i < n; i++) {
            char c = list[i];
            if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
            if (c != token[i]) break;
        }
        if (i == n) return 1;
    }
    return 0;
}

static int is_redirect(int status)
{
    return status == 301 || status == 302 || status == 303 ||
           status == 307 || status == 308;
}

static int on_header(void *user, const w9xhttp_response *resp, const char *line)
{
    sink *k = (sink *)user;
    if (line != NULL) return 0;
    /* End of headers: decide what to do with the body. */
    k->discard = is_redirect(resp->status) && resp->location[0] != '\0';
    if (k->discard) return 0;
    k->stored = 0;
    k->total = 0;
    if (k->want_gzip && has_token(resp->content_encoding, "gzip")) {
        unsigned long limit = k->buf == NULL ? GZ_FILE_LIMIT :
            (unsigned long)k->cap > GZ_MEM_COUNT_LIMIT ? (unsigned long)k->cap :
            GZ_MEM_COUNT_LIMIT;
        k->gz = w9xgz_new(limit, deliver, k);
        if (k->gz == NULL) { k->err = W9XTLS_ERR_NOMEM; return 1; }
    }
    /* A compressed Content-Length says nothing about the decompressed size. */
    if (k->gz == NULL && k->buf != NULL && resp->content_length > k->cap) {
        /* Known not to fit: report the size without downloading it all. */
        k->total = resp->content_length;
        k->err = W9XTLS_ERR_BUFFER;
        return 1;
    }
    if (k->path != NULL) {
        k->fp = fopen(k->path, "wb");
        if (k->fp == NULL) {
            w9xtls__set_detail("cannot create", k->path);
            k->err = W9XTLS_ERR_FILE;
            return 1;
        }
    }
    return 0;
}

static int gz_error(sink *k, int r)
{
    if (r == W9XGZ_ERR_ABORT && k->err) return 1;       /* deliver() failed */
    if (r == W9XGZ_ERR_LIMIT && k->buf != NULL) {
        w9xtls__set_detail("compressed response expands past 64 MB", NULL);
        k->err = W9XTLS_ERR_BUFFER;
        k->total = -1;                                    /* size unknown */
        return 1;
    }
    w9xtls__set_detail("gzip", w9xgz_strerror(r));
    k->err = r == W9XGZ_ERR_NOMEM ? W9XTLS_ERR_NOMEM : W9XTLS_ERR_HTTP;
    return 1;
}

static int on_body(void *user, const char *data, int len)
{
    sink *k = (sink *)user;
    if (k->discard) return 0;
    if (k->gz != NULL) {
        int r = w9xgz_feed(k->gz, (const unsigned char *)data, (size_t)len);
        return r == W9XGZ_OK ? 0 : gz_error(k, r);
    }
    return deliver(k, data, len);
}

static int tls_read(void *io, void *buf, int len)
{
    return w9xtls_read((w9xtls_conn *)io, buf, len);
}

static int tls_write(void *io, const void *buf, int len)
{
    return w9xtls_write((w9xtls_conn *)io, buf, len);
}

/* Resolve a Location header against the current URL. Only https:// results
 * are accepted: following a redirect to http:// would silently drop the
 * encryption the caller asked for. */
static int resolve_location(const char *cur_host, unsigned short cur_port,
                            const char *cur_path, const char *loc,
                            char *out, size_t cap)
{
    char hostport[HOST_CAP + 8];
    if (cur_port == 443) strcpy(hostport, cur_host);
    else sprintf(hostport, "%s:%u", cur_host, (unsigned)cur_port);

    if (strncmp(loc, "https://", 8) == 0 || strncmp(loc, "HTTPS://", 8) == 0) {
        if (strlen(loc) >= cap) return W9XTLS_ERR_URL;
        strcpy(out, loc);
    } else if (strstr(loc, "://") != NULL) {
        w9xtls__set_detail("refusing redirect away from https", loc);
        return W9XTLS_ERR_REDIRECT;
    } else if (loc[0] == '/' && loc[1] == '/') {
        if (strlen(loc) + 7 >= cap) return W9XTLS_ERR_URL;
        sprintf(out, "https:%s", loc);
    } else if (loc[0] == '/') {
        if (strlen(hostport) + strlen(loc) + 9 >= cap) return W9XTLS_ERR_URL;
        sprintf(out, "https://%s%s", hostport, loc);
    } else {
        /* relative to the current directory */
        const char *slash = strrchr(cur_path, '/');
        size_t dir = slash ? (size_t)(slash - cur_path) + 1 : 0;
        if (strlen(hostport) + dir + strlen(loc) + 10 >= cap) return W9XTLS_ERR_URL;
        sprintf(out, "https://%s", hostport);
        if (dir == 0) strcat(out, "/");
        else strncat(out, cur_path, dir);
        strcat(out, loc);
    }
    return W9XTLS_OK;
}

static int fetch(w9xtls_ctx *ctx, const char *url_in, const char *extra_in,
                 sink *k, int *http_status)
{
    char *url = NULL, *extra = NULL;
    char *host = NULL, *path = NULL;
    char scheme[16], hostport[HOST_CAP + 8];
    unsigned short port;
    w9xhttp_response resp;
    w9xhttp_io io;
    w9xhttp_req q;
    int hops, rc = W9XTLS_ERR_REDIRECT;
    unsigned long limit = w9xtls__ctx_deadline(ctx), deadline = 0;

    if (http_status) *http_status = 0;
    if (ctx == NULL || url_in == NULL) return W9XTLS_ERR_ARG;
    if (strlen(url_in) >= URL_CAP) {
        w9xtls__set_detail("URL too long", NULL);
        return W9XTLS_ERR_URL;
    }
    url = (char *)malloc(URL_CAP);
    host = (char *)malloc(HOST_CAP);
    path = (char *)malloc(PATH_CAP);
    extra = (char *)malloc((extra_in ? strlen(extra_in) : 0) + 64);
    if (!url || !host || !path || !extra) { rc = W9XTLS_ERR_NOMEM; goto out; }
    if (limit) {
        deadline = w9xp_ticks_ms() + limit;
        if (deadline == 0) deadline = 1;        /* 0 means "none" */
    }
    strcpy(url, url_in);
    strcpy(extra, extra_in ? extra_in : "");
    if (!w9xtls__pool_enabled(ctx))
        strcat(extra, "Connection: close\r\n");   /* HTTP/1.1 default: keep */
    /* Ask for gzip unless turned off, or the caller chose an encoding (then
     * the body is handed over exactly as received). */
    k->want_gzip = w9xtls__ctx_gzip(ctx) && !has_token(extra, "accept-encoding:");
    if (k->want_gzip) strcat(extra, "Accept-Encoding: gzip\r\n");

    for (hops = 0; hops <= MAX_REDIRECTS; hops++) {
        w9xtls_conn *conn;
        int err = 0, r, reused;

        if (w9xhttp_parse_url(url, scheme, sizeof(scheme), host, HOST_CAP,
                              &port, path, PATH_CAP) != 0 ||
            strcmp(scheme, "https") != 0) {
            w9xtls__set_detail(hops ? "bad redirect URL" : "not an https:// URL", url);
            rc = hops ? W9XTLS_ERR_REDIRECT : W9XTLS_ERR_URL;
            goto out;
        }
        if (port == 443) strcpy(hostport, host);
        else sprintf(hostport, "%s:%u", host, (unsigned)port);
        memset(&q, 0, sizeof(q));
        q.method = "GET";
        q.host = hostport;
        q.path = path;
        q.extra_headers = extra;
        q.body_len = -1;

        /* An idle connection from an earlier fetch, if there is one. */
        conn = w9xtls__pool_take(ctx, host, port);
        reused = conn != NULL;
        if (reused) w9xtls__conn_set_deadline(conn, deadline);
        for (;;) {
            if (conn == NULL) {
                conn = w9xtls__connect_until(ctx, host, port, deadline, &err);
                if (conn == NULL) { rc = err; goto out; }
            }
            io.read = tls_read; io.write = tls_write; io.ctx = conn;
            memset(&resp, 0, sizeof(resp));
            k->discard = 0;
            k->err = 0;
            w9xgz_free(k->gz);
            k->gz = NULL;
            r = w9xhttp_request_ex(&io, &q, &resp, on_header, on_body, k);
            if (r == W9XHTTP_OK && k->gz != NULL) {
                int g = w9xgz_finish(k->gz);
                if (g != W9XGZ_OK) {
                    gz_error(k, g);
                    r = W9XHTTP_ERR_ABORT;
                }
            }
            if (reused && r != W9XHTTP_OK && resp.status == 0 && !k->err &&
                !w9xtls__conn_deadline_hit(conn)) {
                /* The server closed the idle connection just as we used it
                 * (nothing was received, so repeating the GET is safe). */
                w9xtls_close(conn);
                conn = NULL;
                reused = 0;
                continue;
            }
            break;
        }
        if (r == W9XHTTP_ERR_IO && w9xtls__conn_deadline_hit(conn)) {
            w9xtls_close(conn);
            w9xtls__set_detail("the overall time limit (deadline) ran out", NULL);
            rc = W9XTLS_ERR_TIMEOUT;
            goto out;
        }
        /* Keep the connection only after a complete response that leaves
         * it usable (not after an abort mid-body). */
        if (r == W9XHTTP_OK && resp.keep_alive) w9xtls__pool_put(ctx, conn);
        else w9xtls_close(conn);
        if (http_status) *http_status = resp.status;

        if (r != W9XHTTP_OK) {
            if (r == W9XHTTP_ERR_ABORT && k->err) { rc = k->err; goto out; }
            w9xtls__set_detail("HTTP", w9xhttp_strerror(r));
            rc = r == W9XHTTP_ERR_IO ? W9XTLS_ERR_IO : W9XTLS_ERR_HTTP;
            goto out;
        }
        if (!k->discard) { rc = W9XTLS_OK; goto out; }

        /* Redirect: work out the next URL from this one. */
        {
            char *next = (char *)malloc(URL_CAP);
            if (next == NULL) { rc = W9XTLS_ERR_NOMEM; goto out; }
            r = resolve_location(host, port, path, resp.location, next, URL_CAP);
            if (r != W9XTLS_OK) { free(next); rc = r; goto out; }
            strcpy(url, next);
            free(next);
        }
    }
    w9xtls__set_detail("more than 5 redirects", url);
    rc = W9XTLS_ERR_REDIRECT;

out:
    w9xgz_free(k->gz);
    k->gz = NULL;
    free(url); free(host); free(path); free(extra);
    return rc;
}

W9XTLS_API int W9XTLS_CALL w9xtls_fetch_mem(w9xtls_ctx *ctx, const char *url,
        const char *extra_headers, char *buf, long bufsize,
        long *body_len, int *http_status)
{
    sink k;
    int rc;

    if (body_len) *body_len = 0;
    if (buf == NULL || bufsize < 0) return W9XTLS_ERR_ARG;
    memset(&k, 0, sizeof(k));
    k.buf = buf;
    k.cap = bufsize;
    rc = fetch(ctx, url, extra_headers, &k, http_status);
    if (body_len) *body_len = k.total;
    if (rc == W9XTLS_OK && k.total > k.cap)
        rc = W9XTLS_ERR_BUFFER;
    if (rc == W9XTLS_ERR_BUFFER && k.total >= 0) {
        char sizes[80];
        sprintf(sizes, "body is %ld bytes, buffer holds %ld", k.total, k.cap);
        w9xtls__set_detail(sizes, NULL);
    }
    if (rc == W9XTLS_OK && k.stored < k.cap) buf[k.stored] = '\0';
    return rc;
}

W9XTLS_API int W9XTLS_CALL w9xtls_fetch_file(w9xtls_ctx *ctx, const char *url,
        const char *extra_headers, const char *path,
        long *body_len, int *http_status)
{
    sink k;
    int rc;

    if (body_len) *body_len = 0;
    if (path == NULL || *path == '\0') return W9XTLS_ERR_ARG;
    memset(&k, 0, sizeof(k));
    k.path = path;
    rc = fetch(ctx, url, extra_headers, &k, http_status);
    if (k.fp != NULL) {
        if (fclose(k.fp) != 0 && rc == W9XTLS_OK) {
            w9xtls__set_detail("write failed", path);
            rc = W9XTLS_ERR_FILE;
        }
        if (rc != W9XTLS_OK) remove(path);
    }
    if (body_len) *body_len = k.total;
    return rc;
}
