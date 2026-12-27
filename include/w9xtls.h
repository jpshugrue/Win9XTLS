/*
 * w9xtls.h -- modern TLS (1.2 / 1.3) client for Windows 95/98/ME.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * A small, blocking API over wolfSSL:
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
 *
 * W9XTLS.DLL: on Windows every function uses the __stdcall convention (like
 * the Win32 API) and the DLL exports them under their plain names, so they
 * can be called from C, Visual Basic 5/6 (Declare) and Delphi alike. C/C++
 * programs link with the import library (w9xtls_dll.lib for Open Watcom;
 * W9XTLS.DEF builds one for other compilers) or the static w9xtls.lib.
 *
 * Threads: different connections may be used from different threads at
 * the same time, also through one shared context (its session cache and
 * keep-alive pool are locked, as is wolfSSL's shared state). Rules: use
 * each connection from one thread at a time; call w9xtls_global_init and
 * w9xtls_global_cleanup from one thread, while no other is using the
 * library; finish setting up a context (CAs, options, keep-alive) before
 * other threads use it. w9xtls_last_error_detail() is per thread.
 */
#ifndef W9XTLS_H
#define W9XTLS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define W9XTLS_VERSION_STRING "0.6.0"

/* Calling convention and linkage of every function below. */
#if defined(_WIN32) || defined(__NT__)
#  define W9XTLS_CALL __stdcall
#else
#  define W9XTLS_CALL
#endif
#ifndef W9XTLS_API
#  define W9XTLS_API
#endif

/* Binary interface version of W9XTLS.DLL. It changes only if an existing
 * function or structure changes incompatibly; new functions don't change
 * it. Programs can compare w9xtls_abi_version() with this at startup. */
#define W9XTLS_ABI_VERSION 1

/* ---- Error codes ------------------------------------------------------- */
#define W9XTLS_OK              0
#define W9XTLS_ERR_ARG        (-1)   /* bad argument                        */
#define W9XTLS_ERR_NOMEM      (-2)
#define W9XTLS_ERR_INIT       (-3)   /* library/Winsock not initialized     */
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
#define W9XTLS_ERR_URL        (-14)  /* not a valid https:// URL            */
#define W9XTLS_ERR_HTTP       (-15)  /* malformed or truncated HTTP response */
#define W9XTLS_ERR_REDIRECT   (-16)  /* too many redirects, or a redirect
                                        away from https:// (refused)       */
#define W9XTLS_ERR_BUFFER     (-17)  /* body larger than the buffer given;
                                        *body_len holds its full size      */
#define W9XTLS_ERR_FILE       (-18)  /* output file could not be written    */
#define W9XTLS_ERR_TIME       (-19)  /* no usable time from the SNTP server */

/* ---- Protocol versions ------------------------------------------------- */
#define W9XTLS_TLS_ANY   0           /* negotiate: TLS 1.3, else TLS 1.2    */
#define W9XTLS_TLS12     12
#define W9XTLS_TLS13     13

/* All fields are 4 bytes wide on Win32 (no padding): Visual Basic can pass
 * a Type of eight Longs, Delphi a packed record. The layout is frozen for
 * ABI version 1; later options will come as functions. */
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

/* Initialize Winsock, the entropy pool and wolfSSL. seed_file may be NULL;
 * if given, it is loaded (and immediately rewritten) to carry randomness
 * across runs, so it must be in a writable folder (not on a CD), and
 * programs must not ship one: every copy would start from the same seed.
 * Returns W9XTLS_OK or W9XTLS_ERR_INIT / W9XTLS_ERR_ENTROPY.
 *
 * Calls are counted: each successful w9xtls_global_init() needs one
 * w9xtls_global_cleanup(), and the library shuts down at the last one, so
 * independent components of one program can each init and clean up. Only
 * the first caller's seed_file is used. */
W9XTLS_API int W9XTLS_CALL w9xtls_global_init(const char *seed_file);

/* Undo one w9xtls_global_init(). The last call saves a fresh seed file (if
 * one was given) and shuts everything down. */
W9XTLS_API void W9XTLS_CALL w9xtls_global_cleanup(void);

/* For GUI apps: forward window messages to improve the entropy pool. */
W9XTLS_API void W9XTLS_CALL w9xtls_entropy_event(unsigned long msg, unsigned long wparam,
                          unsigned long lparam);

/* ---- Contexts (configuration + trust store, reusable) ------------------ */

W9XTLS_API void W9XTLS_CALL w9xtls_options_default(w9xtls_options *opt);
W9XTLS_API w9xtls_ctx * W9XTLS_CALL w9xtls_ctx_new(const w9xtls_options *opt);  /* NULL = defaults */
W9XTLS_API void W9XTLS_CALL w9xtls_ctx_free(w9xtls_ctx *ctx);

/* Add trust anchors. DER is one certificate; PEM may hold several.
 * Return the number of certificates added, or a negative error. */
W9XTLS_API int W9XTLS_CALL w9xtls_ctx_add_ca_der(w9xtls_ctx *ctx, const unsigned char *der, size_t len);
W9XTLS_API int W9XTLS_CALL w9xtls_ctx_add_ca_pem(w9xtls_ctx *ctx, const char *pem, size_t len);
W9XTLS_API int W9XTLS_CALL w9xtls_ctx_add_ca_file(w9xtls_ctx *ctx, const char *path); /* DER or PEM */

/* Add the certificates in ROOTS.PEM in the program's own folder (the .exe's
 * folder, also when called from W9XTLS.DLL), so users can add roots, or
 * replace the built-in ones (with no_builtin_cas), without a rebuild.
 * Returns the number added, 0 if there is no ROOTS.PEM, or a negative error
 * if the file exists but can't be used. */
W9XTLS_API int W9XTLS_CALL w9xtls_ctx_add_local_cas(w9xtls_ctx *ctx);

/* Number of built-in root certificates compiled in. */
W9XTLS_API unsigned W9XTLS_CALL w9xtls_builtin_ca_count(void);

/* Session resumption. Each context remembers the TLS session of the last
 * few hosts it connected to (W9XTLS_SESSION_SLOTS, keyed by exact host and
 * port), so the next w9xtls_connect() to the same host can skip the key
 * exchange and certificate-chain check: TLS 1.3 tickets and TLS 1.2
 * tickets / session IDs. The server decides; when it declines, a normal
 * full handshake with full verification happens instead. Sessions live in
 * memory only and are dropped by w9xtls_ctx_free(). This forgets them
 * now (e.g. after the trust store changes, or to time a cold handshake). */
#define W9XTLS_SESSION_SLOTS 8
W9XTLS_API void W9XTLS_CALL w9xtls_ctx_forget_sessions(w9xtls_ctx *ctx);

/* ---- Connections ------------------------------------------------------- */

/* Resolve, connect, handshake, verify chain and hostname (SNI is sent).
 * On failure returns NULL and stores an error code in *err (if non-NULL). */
W9XTLS_API w9xtls_conn * W9XTLS_CALL w9xtls_connect(w9xtls_ctx *ctx, const char *host,
                            unsigned short port, int *err);

/* Read up to len bytes. Returns >0 bytes, 0 when the peer closed cleanly,
 * or a negative W9XTLS_ERR_* code. */
W9XTLS_API int W9XTLS_CALL w9xtls_read(w9xtls_conn *c, void *buf, int len);

/* Write up to len bytes; returns bytes written or a negative error. */
W9XTLS_API int W9XTLS_CALL w9xtls_write(w9xtls_conn *c, const void *buf, int len);
/* Write everything or fail. */
W9XTLS_API int W9XTLS_CALL w9xtls_write_all(w9xtls_conn *c, const void *buf, int len);

/* For connection reuse: 1 if the connection looks idle and usable (no
 * unread data, peer has not closed), 0 if it should be discarded. */
W9XTLS_API int W9XTLS_CALL w9xtls_conn_alive(w9xtls_conn *c);

/* Send close_notify (best effort) and free the connection. Close every
 * connection before freeing the context it came from. */
W9XTLS_API void W9XTLS_CALL w9xtls_close(w9xtls_conn *c);

/* Connection details. */
W9XTLS_API const char * W9XTLS_CALL w9xtls_conn_version(w9xtls_conn *c);   /* "TLSv1.3" ...      */
W9XTLS_API const char * W9XTLS_CALL w9xtls_conn_cipher(w9xtls_conn *c);
W9XTLS_API unsigned long W9XTLS_CALL w9xtls_conn_handshake_ms(w9xtls_conn *c);
/* 1 if this connection resumed an earlier session (abbreviated handshake). */
W9XTLS_API int W9XTLS_CALL w9xtls_conn_resumed(w9xtls_conn *c);

/* ---- One-call HTTPS fetch ---------------------------------------------- */

/* GET an https:// URL. Connections are reused between calls to the same
 * host when the server allows it (see w9xtls_ctx_set_keepalive), and new
 * connections resume the TLS session, so repeat calls are fast. Redirects
 * (301/302/303/307/308) are followed up to 5 times, but only to other
 * https:// URLs. extra_headers may be NULL or lines like
 * "User-Agent: MyApp/1.0 (me@example.com)\r\n" (sites such as Wikipedia
 * ask for a descriptive User-Agent).
 *
 * Returns W9XTLS_OK once a complete response arrived, whatever its HTTP
 * status: check *http_status (200, 404, ...). Otherwise a negative
 * W9XTLS_ERR_* code (with w9xtls_last_error_detail() for the reason).
 * http_status and body_len may be NULL. */

/* Into memory. On success *body_len is the body size; if it is smaller
 * than bufsize the body is also NUL-terminated. If the body does not fit,
 * the first bufsize bytes are stored and W9XTLS_ERR_BUFFER is returned,
 * with *body_len set to the full size so the caller can retry with a larger
 * buffer (-1 if a compressed body would expand past 64 MB). */
W9XTLS_API int W9XTLS_CALL w9xtls_fetch_mem(w9xtls_ctx *ctx, const char *url,
        const char *extra_headers, char *buf, long bufsize,
        long *body_len, int *http_status);

/* Into a file (created or overwritten). On a network or protocol error the
 * partial file is deleted. */
W9XTLS_API int W9XTLS_CALL w9xtls_fetch_file(w9xtls_ctx *ctx, const char *url,
        const char *extra_headers, const char *path,
        long *body_len, int *http_status);

/* Overall time limit for each w9xtls_fetch_mem / _file call on this
 * context: connecting, handshakes, redirects and the whole download must
 * finish within total_ms, or the call fails with W9XTLS_ERR_TIMEOUT. 0 (the
 * default) means no overall limit; the per-operation timeout_ms still
 * applies. Name lookups (DNS) can't be interrupted on Windows 9x and may
 * add to it. */
W9XTLS_API void W9XTLS_CALL w9xtls_ctx_set_deadline(w9xtls_ctx *ctx, unsigned long total_ms);

/* Connection reuse (HTTP keep-alive) for the fetch API. After a fetch, the
 * connection stays open if the server allows it, and the next fetch to the
 * same host and port reuses it: no handshake at all. Up to
 * W9XTLS_POOL_SLOTS idle connections are kept per context, each for at
 * most 30 seconds; w9xtls_ctx_free() closes them. On by default (4).
 * max_idle 0 turns it off and closes idle connections now, so every fetch
 * makes its own connection with "Connection: close". */
#define W9XTLS_POOL_SLOTS 4
W9XTLS_API void W9XTLS_CALL w9xtls_ctx_set_keepalive(w9xtls_ctx *ctx, int max_idle);

/* Compression for the fetch API. By default fetches send
 * "Accept-Encoding: gzip" and decompress gzip responses as they arrive, so
 * w9xtls_fetch_mem / _file still return the plain body (often 3-10 times
 * less to download). Every gzip member's CRC-32 and length are checked. on
 * = 0 turns this off. If extra_headers contains its own Accept-Encoding,
 * the body is returned exactly as received, compressed or not. */
W9XTLS_API void W9XTLS_CALL w9xtls_ctx_set_gzip(w9xtls_ctx *ctx, int on);

/* ---- Clock ------------------------------------------------------------- */

/* Certificate checks need the right date, and old PCs often have the wrong
 * one (flat CMOS battery). The library can use internet time (SNTP) for its
 * certificate checks instead, without changing the Windows clock. Settings
 * are process-wide.
 *
 * SNTP is not authenticated: someone who can tamper with your network
 * traffic could feed a wrong time. The library refuses any time earlier
 * than its own build date, so that can't revive long-expired certificates,
 * but leave the mode at W9XTLS_CLOCK_SYSTEM if the PC's clock is right. */
#define W9XTLS_CLOCK_SYSTEM 0   /* use the PC clock (default)              */
#define W9XTLS_CLOCK_AUTO   1   /* after a certificate date error, ask SNTP
                                   once (at most every 10 minutes), and if
                                   the PC clock is off by over 5 minutes,
                                   use the corrected time and retry        */

/* sntp_server: NULL or "" for pool.ntp.org, or "host" / "host:port".
 * W9XTLS_CLOCK_SYSTEM also drops any correction in effect. */
W9XTLS_API int  W9XTLS_CALL w9xtls_set_clock_mode(int mode, const char *sntp_server);

/* Ask an SNTP server now and use its time for certificate checks from then
 * on. *offset_s (may be NULL) gets how far the PC clock is off: positive
 * means it is slow. Returns W9XTLS_OK or W9XTLS_ERR_TIME (no answer, or an
 * answer that was refused; see w9xtls_last_error_detail()). */
W9XTLS_API int  W9XTLS_CALL w9xtls_sync_clock(const char *sntp_server, long *offset_s);

/* Seconds currently added to the PC clock for certificate checks (0 if
 * none). */
W9XTLS_API long W9XTLS_CALL w9xtls_clock_offset(void);

/* ---- Diagnostics ------------------------------------------------------- */

W9XTLS_API const char * W9XTLS_CALL w9xtls_strerror(int err);

/* Human-readable detail for the most recent failure in this process
 * (wolfSSL error text, OS error, or a hint such as "check the system
 * clock"). One buffer for the whole process, overwritten by the next
 * failure. Always returns a valid string. */
W9XTLS_API const char * W9XTLS_CALL w9xtls_last_error_detail(void);

/* Library and wolfSSL version strings. */
W9XTLS_API const char * W9XTLS_CALL w9xtls_version(void);
W9XTLS_API const char * W9XTLS_CALL w9xtls_wolfssl_version(void);
W9XTLS_API int W9XTLS_CALL w9xtls_abi_version(void);       /* W9XTLS_ABI_VERSION      */

#ifdef __cplusplus
}
#endif
#endif /* W9XTLS_H */
