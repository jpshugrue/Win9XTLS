/*
 * w9x_http.c -- tiny HTTP/1.1 client over any byte stream.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "w9x_http.h"

/* Apps talking to APIs with a User-Agent policy (e.g. Wikimedia) should
 * send their own "User-Agent:" in extra_headers, including contact info. */
#define USER_AGENT "Win9XTLS/0.1 (retro-computing HTTPS client)"

#define HDR_LINE_CAP 8192        /* header lines kept intact up to this */

typedef struct {
    const w9xhttp_io *io;
    char  buf[2048];
    int   pos, len;
    int   eof;
    int   truncated;             /* last rd_line() result was cut short   */
    char  line[HDR_LINE_CAP];
} reader;

static int rd_fill(reader *r)
{
    int n;
    if (r->eof) return 0;
    if (r->pos > 0 && r->pos < r->len) {
        memmove(r->buf, r->buf + r->pos, (size_t)(r->len - r->pos));
        r->len -= r->pos; r->pos = 0;
    } else if (r->pos >= r->len) {
        r->pos = r->len = 0;
    }
    if (r->len >= (int)sizeof(r->buf)) return 1;
    n = r->io->read(r->io->ctx, r->buf + r->len, (int)sizeof(r->buf) - r->len);
    if (n < 0) return -1;
    if (n == 0) { r->eof = 1; return 0; }
    r->len += n;
    return 1;
}

/* Longest line we are willing to skip through before calling the response
 * malformed. Real servers send headers of several KB (Content-Security-
 * Policy, Link, Set-Cookie); this only guards against endless garbage. */
#define MAX_LINE_BYTES 65536L

/* Read one line (without CRLF) into out. Lines longer than cap-1 are
 * truncated, not rejected: only a few headers matter to us, and they are
 * short. Returns the stored length, or <0 on error. */
static int rd_line(reader *r, char *out, int cap)
{
    int n = 0;
    long total = 0;

    r->truncated = 0;
    for (;;) {
        int i, f;
        for (i = r->pos; i < r->len; i++) {
            char ch = r->buf[i];
            if (ch == '\n') {
                r->pos = i + 1;
                if (n > 0 && out[n - 1] == '\r') n--;
                out[n] = '\0';
                return n;
            }
            if (++total > MAX_LINE_BYTES) return W9XHTTP_ERR_TOOBIG;
            if (n < cap - 1) out[n++] = ch;
            else r->truncated = 1;
        }
        r->pos = r->len;              /* everything buffered is consumed */
        f = rd_fill(r);
        if (f < 0) return W9XHTTP_ERR_IO;
        if (f == 0) return W9XHTTP_ERR_TRUNC;
    }
}

/* Deliver up to `want` body bytes (want < 0: until EOF). */
static int rd_body(reader *r, long want, w9xhttp_body_fn body, void *user,
                   long *delivered)
{
    while (want != 0) {
        int avail, n;
        if (r->pos >= r->len) {
            int f = rd_fill(r);
            if (f < 0) return W9XHTTP_ERR_IO;
            if (f == 0) return want < 0 ? W9XHTTP_OK : W9XHTTP_ERR_TRUNC;
        }
        avail = r->len - r->pos;
        n = (want >= 0 && (long)avail > want) ? (int)want : avail;
        if (body && body(user, r->buf + r->pos, n) != 0) return W9XHTTP_ERR_ABORT;
        r->pos += n;
        *delivered += n;
        if (want > 0) want -= n;
    }
    return W9XHTTP_OK;
}

static int ci_prefix(const char *s, const char *prefix)
{
    while (*prefix) {
        char a = *s++, b = *prefix++;
        if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
        if (a != b) return 0;
    }
    return 1;
}

static int ci_contains(const char *s, const char *word)
{
    size_t n = strlen(word);
    for (; *s; s++)
        if (strlen(s) >= n && ci_prefix(s, word)) return 1;
    return 0;
}

static const char *skip_ws(const char *s)
{
    while (*s == ' ' || *s == '\t') s++;
    return s;
}

static void copy_trim(char *dst, int cap, const char *src)
{
    int n;
    src = skip_ws(src);
    n = (int)strlen(src);
    while (n > 0 && (src[n - 1] == ' ' || src[n - 1] == '\t')) n--;
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, (size_t)n);
    dst[n] = '\0';
}

static int write_all(const w9xhttp_io *io, const char *s, int len)
{
    while (len > 0) {
        int n = io->write(io->ctx, s, len);
        if (n <= 0) return W9XHTTP_ERR_IO;
        s += n; len -= n;
    }
    return W9XHTTP_OK;
}

static int send_request(const w9xhttp_io *io, const w9xhttp_req *q)
{
    const char *extra = q->extra_headers;
    size_t need = strlen(q->method) + strlen(q->path) + strlen(q->host) +
                  (extra ? strlen(extra) : 0) + strlen(USER_AGENT) + 128;
    char *req = (char *)malloc(need);
    int r;
    if (req == NULL) return W9XHTTP_ERR_IO;
    strcpy(req, q->method); strcat(req, " "); strcat(req, q->path);
    strcat(req, " HTTP/1.1\r\nHost: "); strcat(req, q->host);
    strcat(req, "\r\n");
    if (extra == NULL || !ci_contains(extra, "user-agent:")) {
        strcat(req, "User-Agent: "); strcat(req, USER_AGENT); strcat(req, "\r\n");
    }
    if (q->body_len >= 0) {
        char num[40];
        sprintf(num, "Content-Length: %ld\r\n", q->body_len);
        strcat(req, num);
    }
    if (extra) strcat(req, extra);
    strcat(req, "\r\n");
    r = write_all(io, req, (int)strlen(req));
    free(req);
    if (r == W9XHTTP_OK && q->body_len > 0) {
        const char *b = (const char *)q->body;
        long left = q->body_len;
        while (left > 0 && r == W9XHTTP_OK) {
            int chunk = left > 16384 ? 16384 : (int)left;
            r = write_all(io, b, chunk);
            b += chunk; left -= chunk;
        }
    }
    return r;
}

int w9xhttp_request(const w9xhttp_io *io, const char *method,
                    const char *host, const char *path,
                    const char *extra_headers,
                    w9xhttp_response *resp,
                    w9xhttp_body_fn body, void *user)
{
    w9xhttp_req q;
    memset(&q, 0, sizeof(q));
    q.method = method; q.host = host; q.path = path;
    q.extra_headers = extra_headers;
    q.body = NULL; q.body_len = -1;
    return w9xhttp_request_ex(io, &q, resp, NULL, body, user);
}

/* Strict Content-Length (RFC 9110 8.6): digits only, optional surrounding
 * whitespace; a comma-separated list is accepted only if every value is the
 * same. Returns the length, or -1 if the value is invalid or overflows. */
static long parse_content_length(const char *v)
{
    long result = -1;
    for (;;) {
        long n = 0;
        int digits = 0;
        while (*v == ' ' || *v == '\t') v++;
        while (*v >= '0' && *v <= '9') {
            if (n > (0x7FFFFFFFL - (*v - '0')) / 10) return -1;   /* > 2 GB */
            n = n * 10 + (*v - '0');
            v++; digits++;
        }
        if (!digits) return -1;
        while (*v == ' ' || *v == '\t') v++;
        if (result >= 0 && n != result) return -1;
        result = n;
        if (*v == '\0') return result;
        if (*v != ',') return -1;
        v++;
    }
}

int w9xhttp_request_ex(const w9xhttp_io *io, const w9xhttp_req *q,
                       w9xhttp_response *resp, w9xhttp_header_fn hdr,
                       w9xhttp_body_fn body, void *user)
{
    reader *r;
    char *line;
    int n, rc, conn_close = 0, conn_keep = 0, no_body, interim = 0;
    const int cap = HDR_LINE_CAP;

    if (!io || !io->read || !io->write || !q || !q->method || !q->host ||
        !q->path || !resp || (q->body_len > 0 && q->body == NULL))
        return W9XHTTP_ERR_ARG;
    memset(resp, 0, sizeof(*resp));
    resp->content_length = -1;

    rc = send_request(io, q);
    if (rc != W9XHTTP_OK) return rc;

    r = (reader *)calloc(1, sizeof(*r));
    if (r == NULL) return W9XHTTP_ERR_IO;
    r->io = io;
    line = r->line;

    /* Status line; skip any 1xx interim responses. resp->status stays 0
     * until a final status line has been read, which lets callers tell a
     * dead reused connection (retry) from a real failure. */
    for (;;) {
        n = rd_line(r, line, cap);
        if (n < 0) { free(r); return n; }
        if (strncmp(line, "HTTP/1.", 7) != 0 || n < 12 ||
            line[8] != ' ' || line[9] < '1' || line[9] > '5') {
            free(r); return W9XHTTP_ERR_PROTO;
        }
        if (atoi(line + 9) >= 200 || atoi(line + 9) == 101) {
            resp->http_minor = line[7] - '0';
            resp->status = atoi(line + 9);
            copy_trim(resp->reason, sizeof(resp->reason), line + 12);
            break;
        }
        if (++interim > 16) { free(r); return W9XHTTP_ERR_PROTO; }
        do {                          /* discard 1xx headers */
            n = rd_line(r, line, cap);
            if (n < 0) { free(r); return n; }
        } while (n > 0);
    }

    /* Headers. */
    for (;;) {
        n = rd_line(r, line, cap);
        if (n < 0) {
            free(r);
            return n == W9XHTTP_ERR_TOOBIG ? W9XHTTP_ERR_PROTO : n;
        }
        if (n == 0) break;
        if (ci_prefix(line, "content-length:")) {
            /* An invalid or contradictory length makes the body boundary
             * unknowable: refuse rather than guess. */
            long cl = parse_content_length(line + 15);
            if (cl < 0 || (resp->content_length >= 0 && cl != resp->content_length)) {
                free(r);
                return W9XHTTP_ERR_PROTO;
            }
            resp->content_length = cl;
        }
        else if (ci_prefix(line, "transfer-encoding:"))
            resp->chunked = ci_contains(line + 18, "chunked");
        else if (ci_prefix(line, "connection:")) {
            if (ci_contains(line + 11, "close")) conn_close = 1;
            if (ci_contains(line + 11, "keep-alive")) conn_keep = 1;
        }
        else if (ci_prefix(line, "content-type:"))
            copy_trim(resp->content_type, sizeof(resp->content_type), line + 13);
        else if (ci_prefix(line, "content-encoding:"))
            copy_trim(resp->content_encoding, sizeof(resp->content_encoding), line + 17);
        else if (ci_prefix(line, "location:"))
            copy_trim(resp->location, sizeof(resp->location), line + 9);
        /* Pass headers on; a line longer than HDR_LINE_CAP would arrive
         * corrupted, so it is dropped rather than forwarded. */
        if (hdr && !r->truncated && hdr(user, resp, line) != 0) {
            free(r);
            return W9XHTTP_ERR_ABORT;
        }
    }

    resp->keep_alive = resp->http_minor >= 1 ? !conn_close : conn_keep;
    no_body = ci_prefix(q->method, "HEAD") || resp->status == 204 ||
              resp->status == 304 || (resp->status >= 100 && resp->status < 200);
    if (!no_body && !resp->chunked && resp->content_length < 0)
        resp->keep_alive = 0;      /* body ends when the server closes */

    if (hdr && hdr(user, resp, NULL) != 0) {   /* end of headers */
        free(r);
        return W9XHTTP_ERR_ABORT;
    }

    if (no_body) {
        rc = W9XHTTP_OK;
    } else if (resp->chunked) {
        rc = W9XHTTP_OK;
        for (;;) {
            long size;
            char *end;
            n = rd_line(r, line, cap);
            if (n < 0) { rc = n == W9XHTTP_ERR_TOOBIG ? W9XHTTP_ERR_PROTO : n; break; }
            size = strtol(line, &end, 16);
            if (end == line || size < 0) { rc = W9XHTTP_ERR_PROTO; break; }
            if (size == 0) {
                do {                  /* trailers */
                    n = rd_line(r, line, cap);
                } while (n > 0);
                if (n < 0) rc = n == W9XHTTP_ERR_TOOBIG ? W9XHTTP_ERR_PROTO : n;
                break;
            }
            rc = rd_body(r, size, body, user, &resp->body_bytes);
            if (rc != W9XHTTP_OK) break;
            n = rd_line(r, line, cap);              /* CRLF after data */
            if (n != 0) { rc = n < 0 ? n : W9XHTTP_ERR_PROTO; break; }
        }
    } else if (resp->content_length >= 0) {
        rc = rd_body(r, resp->content_length, body, user, &resp->body_bytes);
    } else {
        rc = rd_body(r, -1, body, user, &resp->body_bytes);
    }

    /* Bytes beyond this response mean we cannot safely reuse the stream. */
    if (r->pos < r->len) resp->keep_alive = 0;
    if (rc != W9XHTTP_OK) resp->keep_alive = 0;
    free(r);
    return rc;
}

int w9xhttp_parse_url(const char *url, char *scheme, int scheme_cap,
                      char *host, int host_cap, unsigned short *port,
                      char *path, int path_cap)
{
    const char *p, *h, *hend, *colon = NULL;
    int n;
    long pnum;

    if (!url || !scheme || !host || !port || !path) return -1;
    if (ci_prefix(url, "https://")) { p = url + 8; *port = 443; n = 5; }
    else if (ci_prefix(url, "http://")) { p = url + 7; *port = 80; n = 4; }
    else return -1;
    if (scheme_cap <= n) return -1;
    memcpy(scheme, url, (size_t)n); scheme[n] = '\0';
    for (n = 0; scheme[n]; n++)
        if (scheme[n] >= 'A' && scheme[n] <= 'Z') scheme[n] = (char)(scheme[n] + 32);

    h = p;
    while (*p && *p != '/' && *p != '?' && *p != '#') {
        if (*p == ':') colon = p;
        if (*p == '@' || *p == '[') return -1;  /* userinfo / IPv6 unsupported */
        p++;
    }
    hend = colon ? colon : p;
    if (hend == h || (int)(hend - h) >= host_cap) return -1;
    memcpy(host, h, (size_t)(hend - h)); host[hend - h] = '\0';
    if (colon) {
        char *e;
        pnum = strtol(colon + 1, &e, 10);
        if (e != p || pnum <= 0 || pnum > 65535) return -1;
        *port = (unsigned short)pnum;
    }
    if (*p == '\0' || *p == '#') {
        if (path_cap < 2) return -1;
        strcpy(path, "/");
    } else {
        const char *end = strchr(p, '#');
        n = end ? (int)(end - p) : (int)strlen(p);
        if (n + 2 > path_cap) return -1;
        if (*p == '?') { path[0] = '/'; memcpy(path + 1, p, (size_t)n); path[n + 1] = '\0'; }
        else { memcpy(path, p, (size_t)n); path[n] = '\0'; }
    }
    return 0;
}

const char *w9xhttp_strerror(int err)
{
    switch (err) {
    case W9XHTTP_OK:         return "ok";
    case W9XHTTP_ERR_IO:     return "transport error";
    case W9XHTTP_ERR_PROTO:  return "malformed HTTP response";
    case W9XHTTP_ERR_TRUNC:  return "response truncated";
    case W9XHTTP_ERR_ABORT:  return "aborted by body callback";
    case W9XHTTP_ERR_ARG:    return "invalid argument";
    case W9XHTTP_ERR_TOOBIG: return "response line longer than 64 KB";
    default:                 return "unknown HTTP error";
    }
}
