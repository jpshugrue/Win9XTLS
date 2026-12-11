/*
 * w98_http.h -- tiny HTTP/1.1 client over any byte stream.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Transport-agnostic: give it read/write callbacks (w98tls_read/write, a
 * plain socket, or a test buffer). Handles Content-Length, chunked
 * transfer-encoding, read-until-close bodies, HEAD/204/304, and reports
 * whether the connection may be reused (keep-alive).
 *
 * It does not decompress: send no Accept-Encoding (the default) or handle
 * gzip yourself.
 */
#ifndef W98_HTTP_H
#define W98_HTTP_H

#ifdef __cplusplus
extern "C" {
#endif

/* >0 bytes, 0 = end of stream, <0 = error */
typedef int (*w98http_read_fn)(void *io, void *buf, int len);
/* bytes written (>0) or <0 = error */
typedef int (*w98http_write_fn)(void *io, const void *buf, int len);
/* Body sink: return 0 to continue, non-zero to abort the transfer. */
typedef int (*w98http_body_fn)(void *user, const char *data, int len);

#define W98HTTP_OK          0
#define W98HTTP_ERR_IO     (-1)  /* transport error                        */
#define W98HTTP_ERR_PROTO  (-2)  /* malformed response                     */
#define W98HTTP_ERR_TRUNC  (-3)  /* stream ended before the body did       */
#define W98HTTP_ERR_ABORT  (-4)  /* body callback asked to stop            */
#define W98HTTP_ERR_ARG    (-5)
#define W98HTTP_ERR_TOOBIG (-6)  /* header line longer than the buffer     */

typedef struct w98http_response {
    int  status;                 /* e.g. 200                               */
    int  http_minor;             /* 0 or 1                                 */
    long content_length;         /* -1 if not given                        */
    int  chunked;
    int  keep_alive;             /* connection reusable after this response */
    long body_bytes;             /* bytes delivered to the body callback    */
    char reason[64];
    char content_type[128];
    char content_encoding[32];
    char location[512];          /* for redirects                          */
} w98http_response;

typedef struct w98http_io {
    w98http_read_fn  read;
    w98http_write_fn write;
    void            *ctx;
} w98http_io;

/* Send one request and read the full response.
 *   method        "GET", "HEAD", ...
 *   host          value for the Host header (add ":port" yourself if not 443/80)
 *   path          request target, e.g. "/w/rest.php/v1/page/Earth/bare"
 *   extra_headers NULL or "Name: value\r\n..." lines (each ending in CRLF)
 *   body/user     receives the decoded body; may be NULL to discard it
 * Returns W98HTTP_OK and fills *resp, or a negative W98HTTP_ERR_* code. */
int w98http_request(const w98http_io *io, const char *method,
                    const char *host, const char *path,
                    const char *extra_headers,
                    w98http_response *resp,
                    w98http_body_fn body, void *user);

/* Split "https://host[:port]/path?query" into parts. Returns 0 or -1.
 * scheme receives "http" or "https"; port defaults to 80/443. */
int w98http_parse_url(const char *url, char *scheme, int scheme_cap,
                      char *host, int host_cap, unsigned short *port,
                      char *path, int path_cap);

const char *w98http_strerror(int err);

#ifdef __cplusplus
}
#endif
#endif
