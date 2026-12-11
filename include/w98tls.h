/*
 * w98tls.h -- modern TLS (1.2 / 1.3) client for Windows 95/98/ME.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * A small, blocking, single-threaded API over wolfSSL:
 *
 *     w98tls_global_init("W98TLS.RND");
 *     ctx  = w98tls_ctx_new(NULL);              -- built-in root CAs
 *     conn = w98tls_connect(ctx, "en.wikipedia.org", 443, &err);
 *     w98tls_write_all(conn, req, len);
 *     n = w98tls_read(conn, buf, sizeof buf);   -- until 0 (closed)
 *     w98tls_close(conn);
 *     w98tls_ctx_free(ctx);
 *     w98tls_global_cleanup();
 *
 * Everything in this header is plain C89 and safe to include from C++.
 */
#ifndef W98TLS_H
#define W98TLS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define W98TLS_VERSION_STRING "0.1.0"

/* ---- Error codes ------------------------------------------------------- */
#define W98TLS_OK              0
#define W98TLS_ERR_ARG        (-1)   /* bad argument                        */
#define W98TLS_ERR_NOMEM      (-2)
#define W98TLS_ERR_INIT       (-3)   /* library/Winsock not initialised     */
#define W98TLS_ERR_ENTROPY    (-4)   /* could not gather enough randomness  */
#define W98TLS_ERR_RESOLVE    (-5)   /* DNS lookup failed                   */
#define W98TLS_ERR_CONNECT    (-6)   /* TCP connect failed                  */
#define W98TLS_ERR_TIMEOUT    (-7)
#define W98TLS_ERR_HANDSHAKE  (-8)   /* TLS negotiation failed              */
#define W98TLS_ERR_VERIFY     (-9)   /* certificate not trusted / mismatch  */
#define W98TLS_ERR_CLOCK      (-10)  /* certificate dates vs. system clock  */
#define W98TLS_ERR_IO         (-11)  /* read/write failed after handshake   */
#define W98TLS_ERR_CLOSED     (-12)  /* peer closed the connection          */
#define W98TLS_ERR_CA         (-13)  /* CA certificate could not be loaded  */

/* ---- Protocol versions ------------------------------------------------- */
#define W98TLS_TLS_ANY   0           /* negotiate: TLS 1.3, else TLS 1.2    */
#define W98TLS_TLS12     12
#define W98TLS_TLS13     13

typedef struct w98tls_options {
    int           min_version;   /* W98TLS_TLS12 (default) or W98TLS_TLS13  */
    int           max_version;   /* W98TLS_TLS_ANY (default), 12 or 13      */
    unsigned long timeout_ms;    /* connect / per-read timeout; 0 = 30000   */
    int           no_builtin_cas;/* 1 = start with an empty trust store     */
    int           insecure_no_verify; /* 1 = DO NOT verify the server.
                                    For lab debugging only; never ship it.  */
    const char   *cipher_list;   /* NULL = library default (ChaCha first)   */
    const char   *alpn;          /* e.g. "http/1.1"; NULL = no ALPN         */
} w98tls_options;

typedef struct w98tls_ctx  w98tls_ctx;
typedef struct w98tls_conn w98tls_conn;

/* ---- Library lifetime -------------------------------------------------- */

/* Initialise Winsock, the entropy pool and wolfSSL. seed_file may be NULL;
 * if given, it is loaded (and immediately rewritten) to carry randomness
 * across runs. Returns W98TLS_OK or W98TLS_ERR_INIT / W98TLS_ERR_ENTROPY. */
int  w98tls_global_init(const char *seed_file);

/* Save a fresh seed file (if one was given) and shut everything down. */
void w98tls_global_cleanup(void);

/* For GUI apps: forward window messages to improve the entropy pool. */
void w98tls_entropy_event(unsigned long msg, unsigned long wparam,
                          unsigned long lparam);

/* ---- Contexts (configuration + trust store, reusable) ------------------ */

void        w98tls_options_default(w98tls_options *opt);
w98tls_ctx *w98tls_ctx_new(const w98tls_options *opt);  /* NULL = defaults */
void        w98tls_ctx_free(w98tls_ctx *ctx);

/* Add trust anchors. DER is one certificate; PEM may hold several.
 * Return the number of certificates added, or a negative error. */
int w98tls_ctx_add_ca_der(w98tls_ctx *ctx, const unsigned char *der, size_t len);
int w98tls_ctx_add_ca_pem(w98tls_ctx *ctx, const char *pem, size_t len);
int w98tls_ctx_add_ca_file(w98tls_ctx *ctx, const char *path); /* DER or PEM */

/* Number of built-in root certificates compiled in. */
unsigned w98tls_builtin_ca_count(void);

/* ---- Connections ------------------------------------------------------- */

/* Resolve, connect, handshake, verify chain and hostname (SNI is sent).
 * On failure returns NULL and stores an error code in *err (if non-NULL). */
w98tls_conn *w98tls_connect(w98tls_ctx *ctx, const char *host,
                            unsigned short port, int *err);

/* Read up to len bytes. Returns >0 bytes, 0 when the peer closed cleanly,
 * or a negative W98TLS_ERR_* code. */
int  w98tls_read(w98tls_conn *c, void *buf, int len);

/* Write up to len bytes; returns bytes written or a negative error. */
int  w98tls_write(w98tls_conn *c, const void *buf, int len);
/* Write everything or fail. */
int  w98tls_write_all(w98tls_conn *c, const void *buf, int len);

/* Send close_notify (best effort) and free the connection. */
void w98tls_close(w98tls_conn *c);

/* Connection details. */
const char   *w98tls_conn_version(w98tls_conn *c);   /* "TLSv1.3" ...      */
const char   *w98tls_conn_cipher(w98tls_conn *c);
unsigned long w98tls_conn_handshake_ms(w98tls_conn *c);

/* ---- Diagnostics ------------------------------------------------------- */

const char *w98tls_strerror(int err);

/* Human-readable detail for the most recent failure on this thread
 * (wolfSSL error text, OS error, or a hint such as "check the system
 * clock"). Always returns a valid string. */
const char *w98tls_last_error_detail(void);

/* Library and wolfSSL version strings. */
const char *w98tls_version(void);
const char *w98tls_wolfssl_version(void);

#ifdef __cplusplus
}
#endif
#endif /* W98TLS_H */
