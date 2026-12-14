/*
 * w9xtls.c -- TLS client wrapper over wolfSSL.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef WOLFSSL_USER_SETTINGS
#define WOLFSSL_USER_SETTINGS
#endif
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfio.h>
#include <wolfssl/error-ssl.h>
#include <wolfssl/internal.h>  /* WOLFSSL_SESSION.timeout (see sess_store) */
#include <wolfssl/wolfcrypt/error-crypt.h>

#include "w9xtls.h"
#include "w9x_platform.h"
#include "w9xtls_int.h"
#include "w9x_entropy.h"
#include "w9x_pem.h"
#include "w9x_ca_bundle.h"
#include "w9x_sha256.h"

#define DEFAULT_TIMEOUT_MS 30000UL
#define MAX_CA_FILE        (1024L * 1024L)
#define MAX_CERT_DER       8192

static const char DEFAULT_CIPHERS[] =
    "TLS13-CHACHA20-POLY1305-SHA256:"
    "TLS13-AES128-GCM-SHA256:"
    "TLS13-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES256-GCM-SHA384";

#define MAX_HOST 256

/* One remembered TLS session. Resumption skips certificate verification,
 * so an entry is only ever offered to the exact host:port it was verified
 * for, and only within the context (trust store, verify mode) that made it. */
struct sess_slot {
    WOLFSSL_SESSION *sess;      /* our own copy (wolfSSL_SESSION_dup)       */
    unsigned long    stamp;     /* w9xp_ticks_ms() when stored              */
    unsigned short   port;
    char             host[MAX_HOST];
};

struct w9xtls_ctx {
    WOLFSSL_CTX     *wctx;
    w9xtls_options   opt;
    char             alpn[64];
    struct sess_slot slots[W9XTLS_SESSION_SLOTS];
};

struct w9xtls_conn {
    WOLFSSL      *ssl;
    w9xtls_ctx   *ctx;
    w9xp_sock     sock;
    unsigned long timeout_ms;
    unsigned long handshake_ms;
    int           io_status;    /* last W9XP_* result seen by the callbacks */
    int           resumed;      /* abbreviated handshake                    */
    int           sess_saved;   /* session already stored in ctx->slots     */
    int           did_read;     /* w9xtls_read has been called              */
    word32        offer_len;    /* TLS 1.3: length and digest of the ticket */
    unsigned char offer_md[W9X_SHA256_LEN]; /* we offered (0 = none)       */
    WOLFSSL_SESSION *spare;     /* copy of the offered session, put back if
                                   a resumed TLS 1.3 connection brings no
                                   new ticket                              */
    unsigned short port;
    char          host[MAX_HOST];
};

static int  g_initialised;
static char g_seed_path[260];
static char g_detail[256];

/* ---------------------------------------------------------------------- */
/* Diagnostics                                                            */
/* ---------------------------------------------------------------------- */

static void set_detail(const char *a, const char *b)
{
    size_t n = 0;
    g_detail[0] = '\0';
    if (a) { strncpy(g_detail, a, sizeof(g_detail) - 1); g_detail[sizeof(g_detail) - 1] = '\0'; }
    n = strlen(g_detail);
    if (b && n + 2 < sizeof(g_detail)) {
        strncat(g_detail, ": ", sizeof(g_detail) - n - 1);
        strncat(g_detail, b, sizeof(g_detail) - strlen(g_detail) - 1);
    }
}

void w9xtls__set_detail(const char *a, const char *b)
{
    set_detail(a, b);
}

static void set_detail_wolf(const char *what, int werr)
{
    char buf[WOLFSSL_MAX_ERROR_SZ];
    char num[24];
    wolfSSL_ERR_error_string_n((unsigned long)werr, buf, sizeof(buf));
    sprintf(num, " (wolfSSL %d)", werr);
    set_detail(what, buf);
    strncat(g_detail, num, sizeof(g_detail) - strlen(g_detail) - 1);
}

const char *W9XTLS_CALL w9xtls_last_error_detail(void)
{
    return g_detail;
}

const char *W9XTLS_CALL w9xtls_strerror(int err)
{
    switch (err) {
    case W9XTLS_OK:             return "success";
    case W9XTLS_ERR_ARG:        return "invalid argument";
    case W9XTLS_ERR_NOMEM:      return "out of memory";
    case W9XTLS_ERR_INIT:       return "library not initialised";
    case W9XTLS_ERR_ENTROPY:    return "not enough entropy to seed the RNG";
    case W9XTLS_ERR_RESOLVE:    return "host name lookup failed";
    case W9XTLS_ERR_CONNECT:    return "TCP connection failed";
    case W9XTLS_ERR_TIMEOUT:    return "timed out";
    case W9XTLS_ERR_HANDSHAKE:  return "TLS handshake failed";
    case W9XTLS_ERR_VERIFY:     return "server certificate not trusted";
    case W9XTLS_ERR_CLOCK:      return "certificate expired or not yet valid";
    case W9XTLS_ERR_IO:         return "TLS I/O error";
    case W9XTLS_ERR_CLOSED:     return "connection closed";
    case W9XTLS_ERR_CA:         return "could not load CA certificate";
    case W9XTLS_ERR_URL:        return "not a valid https:// URL";
    case W9XTLS_ERR_HTTP:       return "malformed or truncated HTTP response";
    case W9XTLS_ERR_REDIRECT:   return "too many redirects, or redirect away from https";
    case W9XTLS_ERR_BUFFER:     return "response larger than the buffer";
    case W9XTLS_ERR_FILE:       return "could not write the output file";
    default:                    return "unknown error";
    }
}

const char *W9XTLS_CALL w9xtls_version(void) { return W9XTLS_VERSION_STRING; }
const char *W9XTLS_CALL w9xtls_wolfssl_version(void) { return wolfSSL_lib_version(); }
int W9XTLS_CALL w9xtls_abi_version(void) { return W9XTLS_ABI_VERSION; }

/* ---------------------------------------------------------------------- */
/* Library lifetime                                                       */
/* ---------------------------------------------------------------------- */

/* Reference counted: several components of one program (an add-in and its
 * host, two libraries) may each call init/cleanup; only the last cleanup
 * shuts the library down. The first caller's seed file is used. */
static unsigned g_init_count;

int W9XTLS_CALL w9xtls_global_init(const char *seed_file)
{
    if (g_initialised) {
        g_init_count++;
        return W9XTLS_OK;
    }
    g_detail[0] = '\0';

    if (w9xp_net_init() != W9XP_OK) {
        set_detail("network initialisation (WSAStartup) failed", NULL);
        return W9XTLS_ERR_INIT;
    }

    g_seed_path[0] = '\0';
    if (seed_file != NULL && strlen(seed_file) < sizeof(g_seed_path)) {
        strcpy(g_seed_path, seed_file);
        w9x_entropy_load_seedfile(g_seed_path);
    }
    if (w9x_entropy_gather() < W9X_ENTROPY_MIN_BITS) {
        set_detail("entropy pool could not be filled; on a GUI app feed "
                   "window messages with w9xtls_entropy_event()", NULL);
        w9xp_net_cleanup();
        return W9XTLS_ERR_ENTROPY;
    }
    if (g_seed_path[0]) w9x_entropy_save_seedfile(g_seed_path);

    if (wolfSSL_Init() != WOLFSSL_SUCCESS) {
        set_detail("wolfSSL_Init failed", NULL);
        w9xp_net_cleanup();
        return W9XTLS_ERR_INIT;
    }
    g_initialised = 1;
    g_init_count = 1;
    return W9XTLS_OK;
}

void W9XTLS_CALL w9xtls_global_cleanup(void)
{
    if (!g_initialised) return;
    if (--g_init_count > 0) return;     /* someone else still uses it */
    if (g_seed_path[0]) w9x_entropy_save_seedfile(g_seed_path);
    wolfSSL_Cleanup();
    w9xp_net_cleanup();
    g_initialised = 0;
}

void W9XTLS_CALL w9xtls_entropy_event(unsigned long msg, unsigned long wparam,
                          unsigned long lparam)
{
    w9x_entropy_add_event(msg, wparam, lparam);
}

/* ---------------------------------------------------------------------- */
/* Contexts                                                               */
/* ---------------------------------------------------------------------- */

void W9XTLS_CALL w9xtls_options_default(w9xtls_options *opt)
{
    memset(opt, 0, sizeof(*opt));
    opt->min_version = W9XTLS_TLS12;
    opt->max_version = W9XTLS_TLS_ANY;
    opt->timeout_ms = DEFAULT_TIMEOUT_MS;
}

unsigned W9XTLS_CALL w9xtls_builtin_ca_count(void)
{
    return w9x_ca_bundle_count;
}

int W9XTLS_CALL w9xtls_ctx_add_ca_der(w9xtls_ctx *ctx, const unsigned char *der, size_t len)
{
    int r;
    if (ctx == NULL || der == NULL || len == 0) return W9XTLS_ERR_ARG;
    r = wolfSSL_CTX_load_verify_buffer(ctx->wctx, der, (long)len,
                                       WOLFSSL_FILETYPE_ASN1);
    if (r != WOLFSSL_SUCCESS) {
        set_detail_wolf("loading CA certificate", r);
        return W9XTLS_ERR_CA;
    }
    return 1;
}

int W9XTLS_CALL w9xtls_ctx_add_ca_pem(w9xtls_ctx *ctx, const char *pem, size_t len)
{
    unsigned char *der;
    size_t pos = 0;
    int added = 0;
    long n;

    if (ctx == NULL || pem == NULL) return W9XTLS_ERR_ARG;
    der = (unsigned char *)malloc(MAX_CERT_DER);
    if (der == NULL) return W9XTLS_ERR_NOMEM;
    while ((n = w9x_pem_next_cert(pem, len, &pos, der, MAX_CERT_DER)) != 0) {
        if (n < 0) { free(der); set_detail("malformed PEM certificate", NULL); return W9XTLS_ERR_CA; }
        if (w9xtls_ctx_add_ca_der(ctx, der, (size_t)n) == 1) added++;
    }
    free(der);
    if (added == 0) {
        if (g_detail[0] == '\0') set_detail("no certificates found in PEM data", NULL);
        return W9XTLS_ERR_CA;
    }
    return added;
}

int W9XTLS_CALL w9xtls_ctx_add_ca_file(w9xtls_ctx *ctx, const char *path)
{
    FILE *f;
    char *buf;
    long size;
    int r;

    if (ctx == NULL || path == NULL) return W9XTLS_ERR_ARG;
    f = fopen(path, "rb");
    if (f == NULL) { set_detail("cannot open CA file", path); return W9XTLS_ERR_CA; }
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (size <= 0 || size > MAX_CA_FILE) {
        fclose(f);
        set_detail("CA file empty or too large", path);
        return W9XTLS_ERR_CA;
    }
    buf = (char *)malloc((size_t)size + 1);
    if (buf == NULL) { fclose(f); return W9XTLS_ERR_NOMEM; }
    if (fread(buf, 1, (size_t)size, f) != (size_t)size) {
        fclose(f); free(buf);
        set_detail("cannot read CA file", path);
        return W9XTLS_ERR_CA;
    }
    fclose(f);
    buf[size] = '\0';
    if (strstr(buf, "-----BEGIN") != NULL)
        r = w9xtls_ctx_add_ca_pem(ctx, buf, (size_t)size);
    else
        r = w9xtls_ctx_add_ca_der(ctx, (const unsigned char *)buf, (size_t)size);
    free(buf);
    return r;
}

static int load_builtin_cas(w9xtls_ctx *ctx)
{
    unsigned i, ok = 0;
    for (i = 0; i < w9x_ca_bundle_count; i++) {
        if (wolfSSL_CTX_load_verify_buffer(ctx->wctx,
                w9x_ca_bundle_der + w9x_ca_bundle_offset[i],
                (long)w9x_ca_bundle_length[i],
                WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS)
            ok++;
    }
    return (int)ok;
}

w9xtls_ctx *w9xtls_ctx_new(const w9xtls_options *opt)
{
    w9xtls_ctx *ctx;
    WOLFSSL_METHOD *method;
    int maxv, minv;

    if (!g_initialised) { set_detail("call w9xtls_global_init first", NULL); return NULL; }
    ctx = (w9xtls_ctx *)calloc(1, sizeof(*ctx));
    if (ctx == NULL) return NULL;
    if (opt) ctx->opt = *opt; else w9xtls_options_default(&ctx->opt);
    if (ctx->opt.timeout_ms == 0) ctx->opt.timeout_ms = DEFAULT_TIMEOUT_MS;
    if (ctx->opt.min_version == 0) ctx->opt.min_version = W9XTLS_TLS12;
    minv = ctx->opt.min_version;
    maxv = ctx->opt.max_version;

    if (maxv == W9XTLS_TLS12)
        method = wolfTLSv1_2_client_method();
    else if (minv == W9XTLS_TLS13 || maxv == W9XTLS_TLS13)
        method = wolfTLSv1_3_client_method();
    else
        method = wolfSSLv23_client_method();

    ctx->wctx = wolfSSL_CTX_new(method);
    if (ctx->wctx == NULL) { free(ctx); set_detail("wolfSSL_CTX_new failed", NULL); return NULL; }
    if (maxv == W9XTLS_TLS_ANY && minv != W9XTLS_TLS13)
        wolfSSL_CTX_SetMinVersion(ctx->wctx, WOLFSSL_TLSV1_2);

    if (wolfSSL_CTX_set_cipher_list(ctx->wctx,
            ctx->opt.cipher_list ? ctx->opt.cipher_list : DEFAULT_CIPHERS)
            != WOLFSSL_SUCCESS) {
        set_detail("cipher list rejected", ctx->opt.cipher_list);
        wolfSSL_CTX_free(ctx->wctx); free(ctx);
        return NULL;
    }

    /* Offer X25519 first: fastest key exchange on a CPU without big
     * multipliers, and universally supported by modern servers. */
    wolfSSL_CTX_UseSupportedCurve(ctx->wctx, WOLFSSL_ECC_X25519);
    wolfSSL_CTX_UseSupportedCurve(ctx->wctx, WOLFSSL_ECC_SECP256R1);
    wolfSSL_CTX_UseSupportedCurve(ctx->wctx, WOLFSSL_ECC_SECP384R1);

    /* Ask for RFC 5077 tickets on TLS 1.2 too (TLS 1.3 always uses them). */
    if (!ctx->opt.no_resumption)
        wolfSSL_CTX_UseSessionTicket(ctx->wctx);

    if (ctx->opt.insecure_no_verify)
        wolfSSL_CTX_set_verify(ctx->wctx, WOLFSSL_VERIFY_NONE, NULL);
    else
        wolfSSL_CTX_set_verify(ctx->wctx, WOLFSSL_VERIFY_PEER, NULL);

    if (!ctx->opt.no_builtin_cas) load_builtin_cas(ctx);

    if (ctx->opt.alpn != NULL && strlen(ctx->opt.alpn) < sizeof(ctx->alpn))
        strcpy(ctx->alpn, ctx->opt.alpn);
    return ctx;
}

/* ---------------------------------------------------------------------- */
/* Session cache                                                          */
/* ---------------------------------------------------------------------- */

static int host_eq(const char *a, const char *b)
{
    for (;; a++, b++) {
        int ca = (unsigned char)*a, cb = (unsigned char)*b;
        if (ca >= 'A' && ca <= 'Z') ca += 'a' - 'A';
        if (cb >= 'A' && cb <= 'Z') cb += 'a' - 'A';
        if (ca != cb) return 0;
        if (ca == 0) return 1;
    }
}

static void slot_clear(struct sess_slot *sl)
{
    if (sl->sess) wolfSSL_SESSION_free(sl->sess);
    memset(sl, 0, sizeof(*sl));
}

void W9XTLS_CALL w9xtls_ctx_forget_sessions(w9xtls_ctx *ctx)
{
    int i;
    if (ctx == NULL) return;
    for (i = 0; i < W9XTLS_SESSION_SLOTS; i++) slot_clear(&ctx->slots[i]);
}

/* Remove and return the stored session for host:port (the caller owns it).
 * Entries are single-use: TLS 1.3 tickets should not be replayed, and the
 * new connection stores a fresh session once it has one. */
static WOLFSSL_SESSION *sess_take(w9xtls_ctx *ctx, const char *host,
                                  unsigned short port)
{
    int i;
    for (i = 0; i < W9XTLS_SESSION_SLOTS; i++) {
        struct sess_slot *sl = &ctx->slots[i];
        if (sl->sess != NULL && sl->port == port && host_eq(sl->host, host)) {
            WOLFSSL_SESSION *s = sl->sess;
            sl->sess = NULL;
            slot_clear(sl);
            return s;
        }
    }
    return NULL;
}

/* Store a copy of the connection's session, replacing any older one for the
 * same host, else an empty slot, else the oldest. */
static void sess_store(w9xtls_conn *c)
{
    w9xtls_ctx *ctx = c->ctx;
    WOLFSSL_SESSION *cur, *copy;
    struct sess_slot *sl = NULL;
    unsigned long now, best_age = 0;
    int i;

    cur = wolfSSL_get1_session(c->ssl);
    if (cur == NULL) return;
    copy = wolfSSL_SESSION_dup(cur);
    wolfSSL_SESSION_free(cur);
    if (copy == NULL) return;
    /* A TLS 1.2 ticket lifetime hint of 0 means "unspecified" (RFC 5077;
     * Go servers send it), but wolfSSL would treat the session as already
     * expired. Use two hours; a server that has forgotten the session just
     * answers with a full handshake. (In TLS 1.3, 0 really means "don't
     * reuse", so it is left alone.) */
    if (wolfSSL_version(c->ssl) != TLS1_3_VERSION && copy->timeout == 0)
        copy->timeout = 7200;   /* no public setter in this wolfSSL profile */
    if (c->spare) { wolfSSL_SESSION_free(c->spare); c->spare = NULL; }

    now = w9xp_ticks_ms();
    for (i = 0; i < W9XTLS_SESSION_SLOTS && sl == NULL; i++) {
        struct sess_slot *t = &ctx->slots[i];
        if (t->sess != NULL && t->port == c->port && host_eq(t->host, c->host))
            sl = t;
    }
    for (i = 0; i < W9XTLS_SESSION_SLOTS && sl == NULL; i++)
        if (ctx->slots[i].sess == NULL) sl = &ctx->slots[i];
    if (sl == NULL) {
        for (i = 0; i < W9XTLS_SESSION_SLOTS; i++) {
            unsigned long age = now - ctx->slots[i].stamp;
            if (sl == NULL || age > best_age) { sl = &ctx->slots[i]; best_age = age; }
        }
    }
    slot_clear(sl);
    sl->sess = copy;
    sl->stamp = now;
    sl->port = c->port;
    strcpy(sl->host, c->host);
    c->sess_saved = 1;
}

/* Length and SHA-256 of the session's current ticket (0 = none). */
static word32 ticket_digest(w9xtls_conn *c, unsigned char md[W9X_SHA256_LEN])
{
    word32 len = 0;
    unsigned char *buf;

    memset(md, 0, W9X_SHA256_LEN);
    /* With a NULL buffer and zero size this only reports the length. */
    wolfSSL_get_SessionTicket(c->ssl, NULL, &len);
    if (len == 0) return 0;
    buf = (unsigned char *)malloc(len);
    if (buf == NULL) return 0;
    if (wolfSSL_get_SessionTicket(c->ssl, buf, &len) != WOLFSSL_SUCCESS)
        len = 0;
    w9x_sha256(buf, len, md);
    free(buf);
    return len;
}

/* Put the offered session back after a resumed TLS 1.3 connection that
 * received no new ticket. Some servers never issue a fresh ticket on a
 * resumed connection; reusing the old one is then the only way to keep
 * resuming (the server is free to refuse it: that costs a full handshake,
 * which is what would happen anyway). */
static void sess_restore_spare(w9xtls_conn *c)
{
    WOLFSSL_SESSION *sp = c->spare;
    struct sess_slot *sl = NULL;
    int i;

    c->spare = NULL;
    if (sp == NULL) return;
    if (c->sess_saved || c->ctx == NULL) { wolfSSL_SESSION_free(sp); return; }
    for (i = 0; i < W9XTLS_SESSION_SLOTS && sl == NULL; i++) {
        struct sess_slot *t = &c->ctx->slots[i];
        if (t->sess != NULL && t->port == c->port && host_eq(t->host, c->host))
            sl = t;             /* another connection stored a newer one */
    }
    if (sl != NULL) { wolfSSL_SESSION_free(sp); return; }
    for (i = 0; i < W9XTLS_SESSION_SLOTS && sl == NULL; i++)
        if (c->ctx->slots[i].sess == NULL) sl = &c->ctx->slots[i];
    if (sl == NULL) { wolfSSL_SESSION_free(sp); return; }
    sl->sess = sp;
    sl->stamp = w9xp_ticks_ms();
    sl->port = c->port;
    strcpy(sl->host, c->host);
    c->sess_saved = 1;
}

/* Called after the handshake and after reads. TLS 1.2 sessions are usable
 * as soon as the handshake ends; a TLS 1.3 session only once the server's
 * NewSessionTicket (sent after the handshake) has been processed. */
static void sess_maybe_store(w9xtls_conn *c)
{
    unsigned char md[W9X_SHA256_LEN];
    word32 len;

    if (c->sess_saved || c->ctx == NULL || c->ctx->opt.no_resumption) return;
    if (wolfSSL_version(c->ssl) != TLS1_3_VERSION) {
        sess_store(c);
        return;
    }
    len = ticket_digest(c, md);
    if (len == 0) return;
    if (len == c->offer_len && memcmp(md, c->offer_md, sizeof(md)) == 0)
        return;                 /* still the ticket we offered */
    sess_store(c);
}

void W9XTLS_CALL w9xtls_ctx_free(w9xtls_ctx *ctx)
{
    if (ctx == NULL) return;
    w9xtls_ctx_forget_sessions(ctx);
    if (ctx->wctx) wolfSSL_CTX_free(ctx->wctx);
    free(ctx);
}

/* ---------------------------------------------------------------------- */
/* I/O callbacks                                                          */
/* ---------------------------------------------------------------------- */

static int io_recv(WOLFSSL *ssl, char *buf, int sz, void *vctx)
{
    w9xtls_conn *c = (w9xtls_conn *)vctx;
    int r = w9xp_tcp_recv(c->sock, buf, sz, c->timeout_ms);
    (void)ssl;
    c->io_status = r < 0 ? r : W9XP_OK;
    if (r > 0) return r;
    switch (r) {
    case W9XP_CLOSED:  return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    case W9XP_TIMEOUT: return WOLFSSL_CBIO_ERR_TIMEOUT;
    default:           return WOLFSSL_CBIO_ERR_GENERAL;
    }
}

static int io_send(WOLFSSL *ssl, char *buf, int sz, void *vctx)
{
    w9xtls_conn *c = (w9xtls_conn *)vctx;
    int r = w9xp_tcp_send(c->sock, buf, sz, c->timeout_ms);
    (void)ssl;
    c->io_status = r < 0 ? r : W9XP_OK;
    if (r > 0) return r;
    if (r == W9XP_TIMEOUT) return WOLFSSL_CBIO_ERR_TIMEOUT;
    return WOLFSSL_CBIO_ERR_CONN_CLOSE;
}

/* ---------------------------------------------------------------------- */
/* Connections                                                            */
/* ---------------------------------------------------------------------- */

static int is_ip_literal(const char *h)
{
    for (; *h; h++)
        if (!((*h >= '0' && *h <= '9') || *h == '.')) return 0;
    return 1;
}

static int map_wolf_error(w9xtls_conn *c, int werr)
{
    if (c->io_status == W9XP_TIMEOUT) {
        set_detail("timed out waiting for the server", NULL);
        return W9XTLS_ERR_TIMEOUT;
    }
    switch (werr) {
    case ASN_BEFORE_DATE_E:
    case ASN_AFTER_DATE_E:
        set_detail_wolf(werr == ASN_AFTER_DATE_E ?
                        "the site's certificate has expired (or this "
                        "computer's date is wrong)" :
                        "the site's certificate is not valid yet (or this "
                        "computer's date is wrong)", werr);
        return W9XTLS_ERR_CLOCK;
    case ASN_NO_SIGNER_E:
    case ASN_SIG_CONFIRM_E:
    case VERIFY_CERT_ERROR:
        set_detail_wolf("certificate chain does not lead to a trusted root",
                        werr);
        return W9XTLS_ERR_VERIFY;
    case DOMAIN_NAME_MISMATCH:
    case IPADDR_MISMATCH:
        set_detail_wolf("certificate does not match the host name", werr);
        return W9XTLS_ERR_VERIFY;
    default:
        set_detail_wolf("TLS handshake", werr);
        return W9XTLS_ERR_HANDSHAKE;
    }
}

static void conn_free(w9xtls_conn *c)
{
    if (c->spare) wolfSSL_SESSION_free(c->spare);
    if (c->ssl) wolfSSL_free(c->ssl);
    if (c->sock != W9XP_BAD_SOCK) w9xp_sock_close(c->sock);
    free(c);
}

/* One attempt: TCP connect, then a TLS handshake that offers `sess` (may be
 * NULL; ownership passes to this function). */
static w9xtls_conn *connect_once(w9xtls_ctx *ctx, const char *host,
                                 unsigned short port, unsigned long addr,
                                 WOLFSSL_SESSION *sess, int *err)
{
    w9xtls_conn *c;
    unsigned long t0;
    int r;

    c = (w9xtls_conn *)calloc(1, sizeof(*c));
    if (c == NULL) {
        if (sess) wolfSSL_SESSION_free(sess);
        *err = W9XTLS_ERR_NOMEM; return NULL;
    }
    c->sock = W9XP_BAD_SOCK;
    c->ctx = ctx;
    c->port = port;
    strcpy(c->host, host);
    c->timeout_ms = ctx->opt.timeout_ms;

    t0 = w9xp_ticks_ms();
    r = w9xp_tcp_connect(addr, port, c->timeout_ms, &c->sock);
    if (r != W9XP_OK) {
        char num[40];
        sprintf(num, "OS error %d", w9xp_last_os_error());
        set_detail(r == W9XP_TIMEOUT ? "connect timed out" : "connect failed", num);
        *err = r == W9XP_TIMEOUT ? W9XTLS_ERR_TIMEOUT : W9XTLS_ERR_CONNECT;
        c->sock = W9XP_BAD_SOCK;
        if (sess) wolfSSL_SESSION_free(sess);
        conn_free(c); return NULL;
    }

    c->ssl = wolfSSL_new(ctx->wctx);
    if (c->ssl == NULL) {
        set_detail("wolfSSL_new failed (RNG seeding or memory)", NULL);
        *err = W9XTLS_ERR_NOMEM;
        if (sess) wolfSSL_SESSION_free(sess);
        conn_free(c); return NULL;
    }
    wolfSSL_SSLSetIORecv(c->ssl, io_recv);
    wolfSSL_SSLSetIOSend(c->ssl, io_send);
    wolfSSL_SetIOReadCtx(c->ssl, c);
    wolfSSL_SetIOWriteCtx(c->ssl, c);

    if (!is_ip_literal(host))
        wolfSSL_UseSNI(c->ssl, WOLFSSL_SNI_HOST_NAME, host,
                       (unsigned short)strlen(host));
    if (!ctx->opt.insecure_no_verify) {
        /* Fail closed: if the name check cannot be armed, do not connect.
         * (wolfSSL_check_domain_name rejects IP literals; those go through
         * the IP-SAN check instead.) */
        r = is_ip_literal(host) ? wolfSSL_check_ip_address(c->ssl, host)
                                : wolfSSL_check_domain_name(c->ssl, host);
        if (r != WOLFSSL_SUCCESS) {
            set_detail("cannot verify this host name", host);
            *err = W9XTLS_ERR_VERIFY;
            if (sess) wolfSSL_SESSION_free(sess);
            conn_free(c); return NULL;
        }
    }
    if (ctx->alpn[0])
        wolfSSL_UseALPN(c->ssl, ctx->alpn, (unsigned)strlen(ctx->alpn),
                        WOLFSSL_ALPN_CONTINUE_ON_MISMATCH);
    /* One key share only (X25519): halves key generation time on old CPUs.
     * Servers lacking X25519 answer with HelloRetryRequest. */
    if (ctx->opt.max_version != W9XTLS_TLS12)
        wolfSSL_UseKeyShare(c->ssl, WOLFSSL_ECC_X25519);

    if (sess != NULL) {
        /* set_session takes its own reference; it refuses expired sessions,
         * in which case we simply do a full handshake. Remember which ticket
         * is offered: any other ticket seen later is a new one from the
         * server, whenever it arrives (even during the handshake). */
        if (wolfSSL_set_session(c->ssl, sess) == WOLFSSL_SUCCESS) {
            c->offer_len = ticket_digest(c, c->offer_md);
            c->spare = wolfSSL_SESSION_dup(sess);
        }
        wolfSSL_SESSION_free(sess);
    }

    r = wolfSSL_connect(c->ssl);
    if (r != WOLFSSL_SUCCESS) {
        *err = map_wolf_error(c, wolfSSL_get_error(c->ssl, r));
        conn_free(c);
        return NULL;
    }
    c->handshake_ms = w9xp_ticks_ms() - t0;
    c->resumed = wolfSSL_session_reused(c->ssl) ? 1 : 0;
    if (!c->resumed || wolfSSL_version(c->ssl) != TLS1_3_VERSION) {
        /* the spare is only needed for a resumed TLS 1.3 connection */
        if (c->spare) { wolfSSL_SESSION_free(c->spare); c->spare = NULL; }
    }
    if (!ctx->opt.no_resumption)
        sess_maybe_store(c);
    return c;
}

w9xtls_conn *w9xtls_connect(w9xtls_ctx *ctx, const char *host,
                            unsigned short port, int *err)
{
    w9xtls_conn *c;
    WOLFSSL_SESSION *sess = NULL;
    unsigned long addr, t0;
    int r, dummy;

    if (err == NULL) err = &dummy;
    *err = W9XTLS_OK;
    g_detail[0] = '\0';
    if (ctx == NULL || host == NULL || *host == '\0') { *err = W9XTLS_ERR_ARG; return NULL; }
    if (strlen(host) >= MAX_HOST) { set_detail("host name too long", NULL); *err = W9XTLS_ERR_ARG; return NULL; }
    if (!g_initialised) { *err = W9XTLS_ERR_INIT; return NULL; }

    t0 = w9xp_ticks_ms();
    r = w9xp_resolve4(host, &addr);
    if (r != W9XP_OK) {
        set_detail("could not resolve", host);
        *err = W9XTLS_ERR_RESOLVE; return NULL;
    }

    if (!ctx->opt.no_resumption)
        sess = sess_take(ctx, host, port);
    c = connect_once(ctx, host, port, addr, sess, err);
    if (c == NULL && sess != NULL &&
        (*err == W9XTLS_ERR_HANDSHAKE || *err == W9XTLS_ERR_IO)) {
        /* A server that mishandles resumption should not cost the caller a
         * failed request: try once more with a full handshake. Certificate
         * and timeout errors are reported as they are. */
        *err = W9XTLS_OK;
        c = connect_once(ctx, host, port, addr, NULL, err);
    }
    if (c != NULL) c->handshake_ms = w9xp_ticks_ms() - t0;
    return c;
}

int W9XTLS_CALL w9xtls_read(w9xtls_conn *c, void *buf, int len)
{
    int r, e;
    if (c == NULL || buf == NULL || len <= 0) return W9XTLS_ERR_ARG;
    c->did_read = 1;
    r = wolfSSL_read(c->ssl, buf, len);
    if (!c->sess_saved) {
        sess_maybe_store(c);
        /* Response data has arrived; a server that issues tickets sends
         * them before it. None came, so let other connections reuse the
         * offered session now rather than when this one is closed. */
        if (r > 0 && !c->sess_saved) sess_restore_spare(c);
    }
    if (r > 0) return r;
    e = wolfSSL_get_error(c->ssl, r);
    if (e == WOLFSSL_ERROR_ZERO_RETURN || e == ZERO_RETURN) return 0;
    if (c->io_status == W9XP_CLOSED || e == SOCKET_PEER_CLOSED_E) {
        /* TCP closed without close_notify: common with HTTP servers. The
         * caller's framing (Content-Length / chunked) detects truncation. */
        set_detail("peer closed without TLS close_notify", NULL);
        return 0;
    }
    if (c->io_status == W9XP_TIMEOUT) { set_detail("read timed out", NULL); return W9XTLS_ERR_TIMEOUT; }
    set_detail_wolf("TLS read", e);
    return W9XTLS_ERR_IO;
}

int W9XTLS_CALL w9xtls_write(w9xtls_conn *c, const void *buf, int len)
{
    int r, e;
    if (c == NULL || buf == NULL || len < 0) return W9XTLS_ERR_ARG;
    if (len == 0) return 0;
    r = wolfSSL_write(c->ssl, buf, len);
    if (r > 0) return r;
    e = wolfSSL_get_error(c->ssl, r);
    if (c->io_status == W9XP_TIMEOUT) { set_detail("write timed out", NULL); return W9XTLS_ERR_TIMEOUT; }
    if (c->io_status == W9XP_CLOSED) return W9XTLS_ERR_CLOSED;
    set_detail_wolf("TLS write", e);
    return W9XTLS_ERR_IO;
}

int W9XTLS_CALL w9xtls_write_all(w9xtls_conn *c, const void *buf, int len)
{
    const char *p = (const char *)buf;
    int done = 0;
    while (done < len) {
        int r = w9xtls_write(c, p + done, len - done);
        if (r < 0) return r;
        done += r;
    }
    return done;
}

int W9XTLS_CALL w9xtls_conn_alive(w9xtls_conn *c)
{
    if (c == NULL || c->ssl == NULL) return 0;
    /* Unread decrypted data, or anything arriving on an idle connection
     * (usually close_notify or a TCP FIN), means it is not reusable. TLS 1.3
     * servers may send NewSessionTicket messages after the handshake; those
     * are consumed by the last read of the previous response in practice,
     * and a stray one only costs us a fresh connection. */
    if (wolfSSL_pending(c->ssl) > 0) return 0;
    return w9xp_sock_readable(c->sock) == 0;
}

void W9XTLS_CALL w9xtls_close(w9xtls_conn *c)
{
    if (c == NULL) return;
    if (c->ssl) {
        unsigned long saved = c->timeout_ms;
        if (!c->sess_saved && c->ctx != NULL && !c->ctx->opt.no_resumption &&
            !c->did_read && wolfSSL_version(c->ssl) == TLS1_3_VERSION) {
            /* Closed without ever reading (e.g. a handshake benchmark): the
             * server's NewSessionTicket arrives about one round trip after
             * the handshake. Wait briefly for it so it can be kept (500 ms:
             * 250 ms was sometimes too short for Wikipedia on a Pentium). Normal
             * HTTP use never gets here: reading the response processes it. */
            char b;
            c->timeout_ms = 500;
            wolfSSL_peek(c->ssl, &b, 1);
            sess_maybe_store(c);
        }
        sess_restore_spare(c);
        c->timeout_ms = 2000;       /* don't hang on a dead peer at exit   */
        wolfSSL_shutdown(c->ssl);
        c->timeout_ms = saved;
        wolfSSL_free(c->ssl);
    }
    w9xp_sock_close(c->sock);
    free(c);
}

const char *W9XTLS_CALL w9xtls_conn_version(w9xtls_conn *c)
{
    return c ? wolfSSL_get_version(c->ssl) : "";
}

const char *W9XTLS_CALL w9xtls_conn_cipher(w9xtls_conn *c)
{
    const char *n = c ? wolfSSL_get_cipher_name(c->ssl) : NULL;
    return n ? n : "";
}

unsigned long W9XTLS_CALL w9xtls_conn_handshake_ms(w9xtls_conn *c)
{
    return c ? c->handshake_ms : 0;
}

int W9XTLS_CALL w9xtls_conn_resumed(w9xtls_conn *c)
{
    return c ? c->resumed : 0;
}
