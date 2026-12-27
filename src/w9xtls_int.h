/*
 * w9xtls_int.h -- internal helpers shared between library source files.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef W9XTLS_INT_H
#define W9XTLS_INT_H

#include "w9xtls.h"

/* Set the text returned by w9xtls_last_error_detail(): "a: b" (b may be
 * NULL). Not exported from W9XTLS.DLL. */
void w9xtls__set_detail(const char *a, const char *b);

/* Deadlines (absolute w9xp_ticks_ms() values; 0 = none), used by the
 * fetch API. */
w9xtls_conn  *w9xtls__connect_until(w9xtls_ctx *ctx, const char *host,
                                    unsigned short port,
                                    unsigned long deadline, int *err);
unsigned long w9xtls__ctx_deadline(w9xtls_ctx *ctx);
void          w9xtls__conn_set_deadline(w9xtls_conn *c, unsigned long deadline);
int           w9xtls__conn_deadline_hit(w9xtls_conn *c);

/* Fetch API: ask for gzip? */
int           w9xtls__ctx_gzip(w9xtls_ctx *ctx);

/* Idle connection pool for the fetch API (keep-alive). */
int           w9xtls__pool_enabled(w9xtls_ctx *ctx);
w9xtls_conn  *w9xtls__pool_take(w9xtls_ctx *ctx, const char *host,
                                unsigned short port);
void          w9xtls__pool_put(w9xtls_ctx *ctx, w9xtls_conn *c);

/* Earliest Unix time the SNTP clock fallback accepts (the date the built-in
 * root store was generated). */
long          w9xtls__clock_floor(void);

/* Where a connection's setup time went (diagnostics for W9XGET -v and
 * --bench; not exported from the DLL). All in milliseconds:
 *   dns   name lookup
 *   tcp   TCP connect
 *   tls   TLS handshake (wolfSSL_connect)
 *   wait  part of tls spent waiting for the network; tls - wait is CPU
 * A retried attempt (failed resumption, clock fix) reports the last one. */
typedef struct {
    unsigned long dns, tcp, tls, wait;
} w9xtls__timing;
void          w9xtls__conn_timing(w9xtls_conn *c, w9xtls__timing *t);

/* Free the calling thread's error-detail text. Threads that used the
 * library and are about to exit call this (W9XPROXY does); otherwise each
 * such thread leaves ~256 bytes behind. */
void          w9xtls__thread_exit(void);

#endif
