/*
 * w9x_http.h -- tiny HTTP/1.1 client over any byte stream.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Transport-agnostic: give it read/write callbacks (w9xtls_read/write, a
 * plain socket, or a test buffer). Handles Content-Length, chunked
 * transfer-encoding, read-until-close bodies, HEAD/204/304, and reports
 * whether the connection may be reused (keep-alive).
 *
 * It does not decompress: send no Accept-Encoding (the default) or handle
 * gzip yourself.
 */
#ifndef W9X_HTTP_H
#define W9X_HTTP_H

#ifdef __cplusplus
extern "C" {
#endif

/* >0 bytes, 0 = end of stream, <0 = error */
typedef int (*w9xhttp_read_fn)(void *io, void *buf, int len);
/* bytes written (>0) or <0 = error */
typedef int (*w9xhttp_write_fn)(void *io, const void *buf, int len);
/* Body sink: return 0 to continue, non-zero to abort the transfer. */
typedef int (*w9xhttp_body_fn)(void *user, const char *data, int len);

#define W9XHTTP_OK          0
#define W9XHTTP_ERR_IO     (-1)  /* transport error                        */
#define W9XHTTP_ERR_PROTO  (-2)  /* malformed response                     */
#define W9XHTTP_ERR_TRUNC  (-3)  /* stream ended before the body did       */
#define W9XHTTP_ERR_ABORT  (-4)  /* body callback asked to stop            */
#define W9XHTTP_ERR_ARG    (-5)
#define W9XHTTP_ERR_TOOBIG (-6)  /* a response line over 64 KB (garbage)   */

typedef struct w9xhttp_response {
    int  status;                 /* e.g. 200; 0 if no response arrived     */
    int  http_minor;             /* 0 or 1                                 */
    long content_length;         /* -1 if not given                        */
    int  chunked;
    int  keep_alive;             /* connection reusable after this response */
    long body_bytes;             /* bytes delivered to the body callback    */
    char reason[64];
    char content_type[128];
    char content_encoding[32];
    char location[512];          /* for redirects                          */
} w9xhttp_response;

typedef struct w9xhttp_io {
    w9xhttp_read_fn  read;
    w9xhttp_write_fn write;
    void            *ctx;
} w9xhttp_io;

/* Send one request and read the full response.
 *   method        "GET", "HEAD", ...
 *   host          value for the Host header (add ":port" yourself if not 443/80)
 *   path          request target, e.g. "/w/rest.php/v1/page/Earth/bare"
 *   extra_headers NULL or "Name: value\r\n..." lines (each ending in CRLF)
 *   body/user     receives the decoded body; may be NULL to discard it
 * Returns W9XHTTP_OK and fills *resp, or a negative W9XHTTP_ERR_* code. */
int w9xhttp_request(const w9xhttp_io *io, const char *method,
                    const char *host, const char *path,
                    const char *extra_headers,
                    w9xhttp_response *resp,
                    w9xhttp_body_fn body, void *user);

/* Split "https://host[:port]/path?query" into parts. Returns 0 or -1.
 * scheme receives "http" or "https"; port defaults to 80/443. */
int w9xhttp_parse_url(const char *url, char *scheme, int scheme_cap,
                      char *host, int host_cap, unsigned short *port,
                      char *path, int path_cap);

/* Extended request: optional request body and a header callback.
 *
 * The header callback is called once per response header line (as
 * received, "Name: value", without CRLF) and finally once with line == NULL
 * when all headers are in (resp then holds status, framing, keep_alive).
 * Return non-zero to abort. Used by W9XPROXY to forward headers. */
typedef int (*w9xhttp_header_fn)(void *user, const w9xhttp_response *resp,
                                 const char *line);

typedef struct w9xhttp_req {
    const char *method;          /* "GET", "POST", ...                     */
    const char *host;            /* Host header value                      */
    const char *path;            /* request target                         */
    const char *extra_headers;   /* NULL or "Name: value\r\n..."           */
    const void *body;            /* request body (may be NULL if len <= 0) */
    long        body_len;        /* -1 = no body and no Content-Length;
                                    >= 0 adds "Content-Length: n"          */
} w9xhttp_req;

int w9xhttp_request_ex(const w9xhttp_io *io, const w9xhttp_req *req,
                       w9xhttp_response *resp, w9xhttp_header_fn hdr,
                       w9xhttp_body_fn body, void *user);

const char *w9xhttp_strerror(int err);

#ifdef __cplusplus
}
#endif
#endif
