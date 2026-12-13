/*
 * w9xtls.h -- modern TLS (1.2 / 1.3) client for Windows 95/98/ME.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * A small, blocking, single-threaded API over wolfSSL:
 *
 *     w9xtls_global_init("W9XTLS.RND");
 *     ctx  = w9xtls_ctx_new(NULL);              -- built-in root CAs
 *     conn = w9xtls_connect(ctx, "en.wikipedia.org", 443, &err);
 *     w9xtls_write_all(conn, req, len);
 *     n = w9xtls_read(conn, buf, sizeof buf);   -- until 0 (closed)
 *     w9xtls_close(conn);
 *     w9xtls_ctx_free(ctx);
 *     w9xtls_global_cleanup();
 *
 * Everything in this header is plain C89 and safe to include from C++.
 */
#ifndef W9XTLS_H
#define W9XTLS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define W9XTLS_VERSION_STRING "0.2.0"

/* ---- Error codes ------------------------------------------------------- */
#define W9XTLS_OK              0
#define W9XTLS_ERR_ARG        (-1)   /* bad argument                        */
#define W9XTLS_ERR_NOMEM      (-2)
#define W9XTLS_ERR_INIT       (-3)   /* library/Winsock not initialised     */
#define W9XTLS_ERR_ENTROPY    (-4)   /* could not gather enough randomness  */
#define W9XTLS_ERR_RESOLVE    (-5)   /* DNS lookup failed                   */
#define W9XTLS_ERR_CONNECT    (-6)   /* TCP connect failed                  */
#define W9XTLS_ERR_TIMEOUT    (-7)
#define W9XTLS_ERR_HANDSHAKE  (-8)   /* TLS negotiation failed              */
#define W9XTLS_ERR_VERIFY     (-9)   /* certificate not trusted / mismatch  */
#define W9XTLS_ERR_CLOCK      (-10)  /* certificate expired / not yet valid
                                        (or the system clock is wrong)     */
#define W9XTLS_ERR_IO         (-11)  /* read/write failed after handshake   */
#define W9XTLS_ERR_CLOSED     (-12)  /* peer closed the connection          */
#define W9XTLS_ERR_CA         (-13)  /* CA certificate could not be loaded  */

/* ---- Protocol versions ------------------------------------------------- */
#define W9XTLS_TLS_ANY   0           /* negotiate: TLS 1.3, else TLS 1.2    */
#define W9XTLS_TLS12     12
#define W9XTLS_TLS13     13

typedef struct w9xtls_options {
    int           min_version;   /* W9XTLS_TLS12 (default) or W9XTLS_TLS13  */
    int           max_version;   /* W9XTLS_TLS_ANY (default), 12 or 13      */
    unsigned long timeout_ms;    /* connect / per-read timeout; 0 = 30000   */
    int           no_builtin_cas;/* 1 = start with an empty trust store     */
    int           insecure_no_verify; /* 1 = DO NOT verify the server.
                                    For lab debugging only; never ship it.  */
    const char   *cipher_list;   /* NULL = library default (ChaCha first)   */
    const char   *alpn;          /* e.g. "http/1.1"; NULL = no ALPN         */
    int           no_resumption; /* 1 = always do a full handshake (no
                                    session tickets / session IDs kept)     */
} w9xtls_options;

typedef struct w9xtls_ctx  w9xtls_ctx;
typedef struct w9xtls_conn w9xtls_conn;

/* ---- Library lifetime -------------------------------------------------- */

/* Initialise Winsock, the entropy pool and wolfSSL. seed_file may be NULL;
 * if given, it is loaded (and immediately rewritten) to carry randomness
 * across runs. Returns W9XTLS_OK or W9XTLS_ERR_INIT / W9XTLS_ERR_ENTROPY. */
int  w9xtls_global_init(const char *seed_file);

/* Save a fresh seed file (if one was given) and shut everything down. */
void w9xtls_global_cleanup(void);

/* For GUI apps: forward window messages to improve the entropy pool. */
void w9xtls_entropy_event(unsigned long msg, unsigned long wparam,
                          unsigned long lparam);

/* ---- Contexts (configuration + trust store, reusable) ------------------ */

void        w9xtls_options_default(w9xtls_options *opt);
w9xtls_ctx *w9xtls_ctx_new(const w9xtls_options *opt);  /* NULL = defaults */
void        w9xtls_ctx_free(w9xtls_ctx *ctx);

/* Add trust anchors. DER is one certificate; PEM may hold several.
 * Return the number of certificates added, or a negative error. */
int w9xtls_ctx_add_ca_der(w9xtls_ctx *ctx, const unsigned char *der, size_t len);
int w9xtls_ctx_add_ca_pem(w9xtls_ctx *ctx, const char *pem, size_t len);
int w9xtls_ctx_add_ca_file(w9xtls_ctx *ctx, const char *path); /* DER or PEM */

/* Number of built-in root certificates compiled in. */
unsigned w9xtls_builtin_ca_count(void);

/* Session resumption. Each context remembers the TLS session of the last
 * few hosts it connected to (W9XTLS_SESSION_SLOTS, keyed by exact host and
 * port), so the next w9xtls_connect() to the same host can skip the key
 * exchange and certificate-chain check: TLS 1.3 tickets and TLS 1.2
 * tickets / session IDs. The server decides; when it declines, a normal
 * full handshake with full verification happens instead. Sessions live in
 * memory only and are dropped by w9xtls_ctx_free(). This forgets them
 * now (e.g. after the trust store changes, or to time a cold handshake). */
#define W9XTLS_SESSION_SLOTS 8
void w9xtls_ctx_forget_sessions(w9xtls_ctx *ctx);

/* ---- Connections ------------------------------------------------------- */

/* Resolve, connect, handshake, verify chain and hostname (SNI is sent).
 * On failure returns NULL and stores an error code in *err (if non-NULL). */
w9xtls_conn *w9xtls_connect(w9xtls_ctx *ctx, const char *host,
                            unsigned short port, int *err);

/* Read up to len bytes. Returns >0 bytes, 0 when the peer closed cleanly,
 * or a negative W9XTLS_ERR_* code. */
int  w9xtls_read(w9xtls_conn *c, void *buf, int len);

/* Write up to len bytes; returns bytes written or a negative error. */
int  w9xtls_write(w9xtls_conn *c, const void *buf, int len);
/* Write everything or fail. */
int  w9xtls_write_all(w9xtls_conn *c, const void *buf, int len);

/* For connection reuse: 1 if the connection looks idle and usable (no
 * unread data, peer has not closed), 0 if it should be discarded. */
int  w9xtls_conn_alive(w9xtls_conn *c);

/* Send close_notify (best effort) and free the connection. Close every
 * connection before freeing the context it came from. */
void w9xtls_close(w9xtls_conn *c);

/* Connection details. */
const char   *w9xtls_conn_version(w9xtls_conn *c);   /* "TLSv1.3" ...      */
const char   *w9xtls_conn_cipher(w9xtls_conn *c);
unsigned long w9xtls_conn_handshake_ms(w9xtls_conn *c);
/* 1 if this connection resumed an earlier session (abbreviated handshake). */
int           w9xtls_conn_resumed(w9xtls_conn *c);

/* ---- Diagnostics ------------------------------------------------------- */

const char *w9xtls_strerror(int err);

/* Human-readable detail for the most recent failure on this thread
 * (wolfSSL error text, OS error, or a hint such as "check the system
 * clock"). Always returns a valid string. */
const char *w9xtls_last_error_detail(void);

/* Library and wolfSSL version strings. */
const char *w9xtls_version(void);
const char *w9xtls_wolfssl_version(void);

#ifdef __cplusplus
}
#endif
#endif /* W9XTLS_H */
