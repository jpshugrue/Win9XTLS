/*
 * w9xproxy.c -- HTTP-to-HTTPS upgrading proxy for Windows 9x.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Old programs (Internet Explorer 3-6, Netscape, download tools, anything
 * with a proxy setting) talk plain HTTP to W9XPROXY on 127.0.0.1. For
 * ordinary web addresses it fetches the page over modern HTTPS (TLS 1.3/1.2,
 * fully verified) and hands it back as HTTP, rewriting "https://" links,
 * redirects and Secure cookie flags so the old program stays on the proxy.
 *
 *   W9XPROXY [-p PORT] [-b ADDR] [-q] [--no-rewrite] [--no-fallback]
 *            [--ca FILE] [--seed FILE]
 *
 *   -p PORT        listen port (default 8080)
 *   -b ADDR        listen address (default 127.0.0.1; 0.0.0.0 = whole LAN,
 *                  which lets other machines use your proxy -- be careful)
 *   -q             quiet: no per-request log lines
 *   --no-rewrite   do not rewrite https:// to http:// in pages
 *   --no-fallback  never fall back to plain HTTP when a site has no HTTPS
 *   --ca FILE      trust FILE (PEM/DER) in addition to the built-in roots
 *                  (a ROOTS.PEM next to W9XPROXY.EXE is always added)
 *   --auto-clock   if a certificate fails its date check, ask an SNTP server
 *                  for the time and retry (for PCs with a wrong clock)
 *   --sntp SERVER  time server for --auto-clock (default pool.ntp.org)
 *   --seed FILE    entropy seed file (default W9XTLS.RND)
 *   --user-agent S send S as the User-Agent instead of the browser's own
 *                  (some sites block 1990s browser identifiers)
 *   --https-port N port used for upgraded connections (testing; default 443)
 *   --http-port N  port used when falling back to plain HTTP (testing; 80)
 *   --upgrade-localhost  treat "localhost" like a public name (testing)
 *   --log FILE     append the request log to FILE instead of the console
 *   --per-site N   upstream connections per site at once (1-8, default 4)
 *
 * W9XPTRAY.EXE is the same proxy without a console window: an icon next to
 * the clock with a menu (status page, start with Windows, exit). It takes
 * the same options and logs nothing unless --log is given.
 *
 * Rules:
 *   http://name/...          (default port)  -> https://name/ over TLS
 *   http://name:8080/...     (explicit port) -> passed through as plain HTTP
 *   http://10.0.0.5/, http://localhost/, http://intranet/ -> plain HTTP
 *   Certificate problems produce an error page; they never cause a silent
 *   downgrade. A site that refuses HTTPS connections entirely (port 443
 *   closed) falls back to plain HTTP unless --no-fallback is given.
 *   http://w9xproxy/ shows a status page.
 *
 * Design: one thread per browser connection (up to MAX_CLIENTS at once), so
 * a slow site or a big download doesn't hold up the rest of the page. A
 * small pool of idle upstream connections lets requests reuse TLS sessions
 * instead of handshaking per image, and at most --per-site (default 4)
 * upstream connections per site are open at once: a full handshake costs
 * ~0.5 s of CPU on a Pentium 166, so starting many in parallel would only
 * slow the page down. Requests beyond that wait for a connection to come
 * free. (2 was too few: one image the browser reads slowly holds a
 * connection for many seconds, and the rest of the page queued behind it.)
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "w9xtls.h"
#include "w9xtls_int.h"   /* w9xtls__thread_exit */
#include "w9x_http.h"
#include "w9x_platform.h"
#include "w9x_entropy.h"

#define PROXY_VERSION     W9XTLS_VERSION_STRING  /* released together */
#define MAX_REQ_HEAD      16384
#define MAX_REQ_BODY      (8L * 1024L * 1024L)
#define POOL_SIZE         8
#define POOL_IDLE_MS      60000UL
#define CLIENT_TIMEOUT_MS 30000UL
#define MAX_CA            8
#define MAX_CLIENTS       16  /* browser connections served at once       */
#define MAX_PER_SITE      4   /* default upstream connections per site    */
#define SITE_WAIT_MS      30000UL  /* wait for a free one, then open anyway */
/* If the browser hangs up mid-download (IE 3 does this for images it cannot
 * display), keep reading up to this much so the upstream connection stays
 * reusable; a fresh TLS handshake costs over a second on a Pentium. */
#define DRAIN_LIMIT       (512L * 1024L)

/* ---------------------------------------------------------------------- */
/* Configuration and statistics                                           */
/* ---------------------------------------------------------------------- */

static struct {
    unsigned short port;
    unsigned long  bind_addr;
    const char    *bind_str;
    unsigned short https_port, http_port;
    int            quiet, rewrite, fallback, upgrade_localhost, auto_clock;
    const char    *sntp;
    const char    *seed;
    const char    *user_agent;
    const char    *ca[MAX_CA];
    int            n_ca;
    const char    *log;
    int            per_site;
} cfg;

#ifdef W9XPROXY_TRAY
#include "w9xproxy_tray.h"
#endif

/* Startup problems: the console version prints them; the tray version has
 * no console and shows a message box. */
static void report(const char *fmt, ...)
{
    char buf[600];
    va_list ap;
    va_start(ap, fmt);
    vsprintf(buf, fmt, ap);
    va_end(ap);
#ifdef W9XPROXY_TRAY
    tray_message(buf);
#else
    fputs(buf, stderr);
#endif
}

static w9xtls_ctx   *g_ctx;
static unsigned long g_start_ms, g_requests, g_handshakes, g_resumed, g_reused, g_errors;
static int           g_active;      /* browser connections being served   */

/* g_lock: statistics, g_active and the upstream pool; g_log_lock keeps each
 * request's log lines together. */
static w9xp_mutex   *g_lock, *g_log_lock;

static void stat_add(unsigned long *counter)
{
    w9xp_mutex_lock(g_lock);
    (*counter)++;
    w9xp_mutex_unlock(g_lock);
}

/* ---------------------------------------------------------------------- */
/* Small string helpers                                                   */
/* ---------------------------------------------------------------------- */

static char lc(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

static int ci_eq_n(const char *a, const char *b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (lc(a[i]) != lc(b[i])) return 0;
        if (a[i] == '\0') return 1;
    }
    return 1;
}

static int ci_prefix(const char *s, const char *p)
{
    return ci_eq_n(s, p, strlen(p));
}

static const char *ci_find(const char *hay, const char *needle)
{
    size_t n = strlen(needle);
    for (; *hay; hay++)
        if (ci_eq_n(hay, needle, n)) return hay;
    return NULL;
}

/* Header name of "Name: value" in lower case into out. */
static void header_name(const char *line, char *out, size_t cap)
{
    size_t i = 0;
    while (line[i] && line[i] != ':' && i + 1 < cap) { out[i] = lc(line[i]); i++; }
    out[i] = '\0';
}

static const char *header_value(const char *line)
{
    const char *v = strchr(line, ':');
    if (v == NULL) return "";
    v++;
    while (*v == ' ' || *v == '\t') v++;
    return v;
}

static int name_in(const char *name, const char *const *list)
{
    for (; *list; list++) if (!strcmp(name, *list)) return 1;
    return 0;
}

/* Growable string buffer. */
typedef struct { char *p; size_t len, cap; int oom; } sbuf;

static void sb_add(sbuf *b, const char *s, size_t n)
{
    if (b->oom) return;
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 1024;
        char *np;
        while (nc < b->len + n + 1) nc *= 2;
        np = (char *)realloc(b->p, nc);
        if (np == NULL) { b->oom = 1; return; }
        b->p = np; b->cap = nc;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
    b->p[b->len] = '\0';
}
static void sb_str(sbuf *b, const char *s) { sb_add(b, s, strlen(s)); }
static void sb_free(sbuf *b) { free(b->p); memset(b, 0, sizeof(*b)); }

/* Copy src into sb replacing every case-insensitive "from" with "to". */
static void sb_replace(sbuf *b, const char *src, const char *from, const char *to)
{
    size_t fl = strlen(from);
    while (*src) {
        if (ci_eq_n(src, from, fl)) { sb_str(b, to); src += fl; }
        else { sb_add(b, src, 1); src++; }
    }
}

static int is_ip_literal(const char *h)
{
    int dots = 0;
    for (; *h; h++) {
        if (*h == '.') dots++;
        else if (*h < '0' || *h > '9') return 0;
    }
    return dots == 3;
}

/* ---------------------------------------------------------------------- */
/* Client (browser) side output                                           */
/* ---------------------------------------------------------------------- */

typedef struct {
    w9xp_sock s;
    int       failed;
    long      total;
    int       n;
    char      buf[8192];
} client_out;

static void co_flush(client_out *co)
{
    int off = 0;
    while (!co->failed && off < co->n) {
        int r = w9xp_tcp_send(co->s, co->buf + off, co->n - off, CLIENT_TIMEOUT_MS);
        if (r <= 0) { co->failed = 1; break; }
        off += r;
    }
    co->n = 0;
}

static void co_write(client_out *co, const char *d, size_t len)
{
    while (len > 0 && !co->failed) {
        size_t room = sizeof(co->buf) - (size_t)co->n;
        size_t k = len < room ? len : room;
        memcpy(co->buf + co->n, d, k);
        co->n += (int)k; d += k; len -= k; co->total += (long)k;
        if (co->n == (int)sizeof(co->buf)) co_flush(co);
    }
}

static void co_str(client_out *co, const char *s) { co_write(co, s, strlen(s)); }

static void html_escape_to(client_out *co, const char *s)
{
    for (; *s; s++) {
        switch (*s) {
        case '<': co_str(co, "&lt;"); break;
        case '>': co_str(co, "&gt;"); break;
        case '&': co_str(co, "&amp;"); break;
        case '"': co_str(co, "&quot;"); break;
        default:  co_write(co, s, 1);
        }
    }
}

static void send_page(client_out *co, int code, const char *reason,
                      const char *title, const char *msg, const char *detail,
                      const char *url)
{
    char line[96];
    sprintf(line, "HTTP/1.0 %d %s\r\n", code, reason);
    co_str(co, line);
    co_str(co, "Content-Type: text/html\r\nCache-Control: no-cache\r\n"
               "Pragma: no-cache\r\nConnection: close\r\n\r\n");
    co_str(co, "<HTML><HEAD><TITLE>");
    html_escape_to(co, title);
    co_str(co, "</TITLE></HEAD><BODY BGCOLOR=\"#FFFFFF\">\n<H2>");
    html_escape_to(co, title);
    co_str(co, "</H2>\n");
    if (url && *url) {
        co_str(co, "<P><TT>");
        html_escape_to(co, url);
        co_str(co, "</TT></P>\n");
    }
    co_str(co, "<P>");
    co_str(co, msg);           /* trusted, may contain markup */
    co_str(co, "</P>\n");
    if (detail && *detail) {
        co_str(co, "<P><SMALL>Details: ");
        html_escape_to(co, detail);
        co_str(co, "</SMALL></P>\n");
    }
    co_str(co, "<HR><SMALL>W9XPROXY " PROXY_VERSION "</SMALL></BODY></HTML>\n");
    /* Internet Explorer replaces error pages shorter than 512 bytes with its
     * own "friendly" page, hiding our explanation. Pad past that limit with
     * blank lines: invisible when rendered, and harmless if cut short (an
     * HTML comment used for padding showed up as text when truncated). */
    {
        static const char pad[] =
            "                                                               \n";
        int k;
        for (k = 0; k < 12; k++) co_str(co, pad);
    }
    co_flush(co);
}

/* ---------------------------------------------------------------------- */
/* Upstream connections and the idle pool                                 */
/* ---------------------------------------------------------------------- */

typedef struct {
    int           in_use;     /* pool slot holds an idle connection       */
    int           tls;
    w9xtls_conn  *t;
    w9xp_sock     s;
    char          key[300];
    unsigned long idle_since;
} upstream;

static upstream g_pool[POOL_SIZE];

/* Upstream connections in use per site (not counting idle pooled ones). */
#define SITE_SLOTS 32
static struct { char key[300]; int busy; } g_sites[SITE_SLOTS];

static int *site_busy(const char *key)   /* g_lock held; NULL if table full */
{
    int i, free_slot = -1;
    for (i = 0; i < SITE_SLOTS; i++) {
        if (g_sites[i].busy > 0 && strcmp(g_sites[i].key, key) == 0)
            return &g_sites[i].busy;
        if (g_sites[i].busy == 0 && free_slot < 0) free_slot = i;
    }
    if (free_slot < 0) return NULL;
    strcpy(g_sites[free_slot].key, key);
    return &g_sites[free_slot].busy;
}

static void site_release(const char *key)
{
    int *b;
    if (key[0] == '\0') return;
    w9xp_mutex_lock(g_lock);
    b = site_busy(key);
    if (b != NULL && *b > 0) (*b)--;
    w9xp_mutex_unlock(g_lock);
}

static void up_close_raw(upstream *u)
{
    if (u->tls) { if (u->t) w9xtls_close(u->t); }
    else if (u->s != W9XP_BAD_SOCK) w9xp_sock_close(u->s);
    memset(u, 0, sizeof(*u));
    u->s = W9XP_BAD_SOCK;
}

/* Close a connection a request was using (it counted against its site). */
static void up_close(upstream *u)
{
    char key[300];
    strcpy(key, u->key);
    up_close_raw(u);
    site_release(key);
}

static int up_alive(upstream *u)
{
    if (u->tls) return w9xtls_conn_alive(u->t);
    return w9xp_sock_readable(u->s) == 0;
}

static int up_read(void *ctx, void *buf, int len)
{
    upstream *u = (upstream *)ctx;
    int r;
    if (u->tls) return w9xtls_read(u->t, buf, len);
    r = w9xp_tcp_recv(u->s, buf, len, CLIENT_TIMEOUT_MS);
    if (r > 0) return r;
    return r == W9XP_CLOSED ? 0 : -1;
}

static int up_write(void *ctx, const void *buf, int len)
{
    upstream *u = (upstream *)ctx;
    if (u->tls) return w9xtls_write(u->t, buf, len);
    return w9xp_tcp_send(u->s, buf, len, CLIENT_TIMEOUT_MS);
}

static void make_key(char *key, int tls, const char *host, unsigned short port)
{
    sprintf(key, "%c:%.255s:%u", tls ? 's' : 'p', host, (unsigned)port);
}

/* Take a live idle connection for key out of the pool (g_lock held). */
static int pool_take_locked(const char *key, upstream *out)
{
    int i;
    unsigned long now = w9xp_ticks_ms();
    for (i = 0; i < POOL_SIZE; i++) {
        upstream *p = &g_pool[i];
        if (!p->in_use || strcmp(p->key, key) != 0) continue;
        *out = *p;
        memset(p, 0, sizeof(*p));
        p->s = W9XP_BAD_SOCK;
        out->in_use = 0;
        if (now - out->idle_since > POOL_IDLE_MS || !up_alive(out)) {
            up_close_raw(out);
            continue;
        }
        return 1;
    }
    return 0;
}

/* Get a connection to key for a request: an idle pooled one (returns 1), or
 * permission to open a new one (returns 0). Waits while --per-site
 * connections to the site are busy, so the next request usually reuses
 * one of them instead of paying for another handshake. */
static int site_acquire(const char *key, upstream *out, int allow_pooled)
{
    unsigned long start = w9xp_ticks_ms();
    for (;;) {
        int *busy;
        w9xp_mutex_lock(g_lock);
        if (allow_pooled && pool_take_locked(key, out)) {
            busy = site_busy(key);
            if (busy) (*busy)++;
            w9xp_mutex_unlock(g_lock);
            return 1;
        }
        busy = site_busy(key);
        if (busy == NULL || *busy < cfg.per_site ||
            w9xp_ticks_ms() - start > SITE_WAIT_MS) {
            if (busy) (*busy)++;
            w9xp_mutex_unlock(g_lock);
            return 0;
        }
        w9xp_mutex_unlock(g_lock);
        w9xp_sleep_ms(20);
    }
}

/* Park a finished connection for reuse (it stops counting as busy). */
static void pool_put(upstream *u)
{
    int i, slot = -1;
    unsigned long oldest = 0, now = w9xp_ticks_ms();
    upstream old;
    int *busy;

    old.in_use = 0;
    w9xp_mutex_lock(g_lock);
    busy = site_busy(u->key);
    if (busy != NULL && *busy > 0) (*busy)--;
    for (i = 0; i < POOL_SIZE; i++) {
        if (!g_pool[i].in_use) { slot = i; break; }
        if (slot < 0 || now - g_pool[i].idle_since > oldest) {
            oldest = now - g_pool[i].idle_since;
            slot = i;
        }
    }
    if (g_pool[slot].in_use) old = g_pool[slot];  /* close outside the lock */
    g_pool[slot] = *u;
    g_pool[slot].in_use = 1;
    g_pool[slot].idle_since = now;
    w9xp_mutex_unlock(g_lock);
    if (old.in_use) up_close_raw(&old);
    memset(u, 0, sizeof(*u));
    u->s = W9XP_BAD_SOCK;
}

static void pool_prune(void)
{
    int i;
    unsigned long now = w9xp_ticks_ms();
    w9xp_mutex_lock(g_lock);
    for (i = 0; i < POOL_SIZE; i++)
        if (g_pool[i].in_use &&
            (now - g_pool[i].idle_since > POOL_IDLE_MS || !up_alive(&g_pool[i])))
            up_close_raw(&g_pool[i]);
    w9xp_mutex_unlock(g_lock);
}

static int pool_count(void)
{
    int i, n = 0;
    w9xp_mutex_lock(g_lock);
    for (i = 0; i < POOL_SIZE; i++) if (g_pool[i].in_use) n++;
    w9xp_mutex_unlock(g_lock);
    return n;
}

/* Open a new upstream connection. Returns a W9XTLS_ERR_* code. */
static int up_open(upstream *u, int tls, const char *host, unsigned short port)
{
    int err = W9XTLS_OK;
    memset(u, 0, sizeof(*u));
    u->s = W9XP_BAD_SOCK;
    u->tls = tls;
    make_key(u->key, tls, host, port);
    if (tls) {
        u->t = w9xtls_connect(g_ctx, host, port, &err);
        if (u->t == NULL) return err;
        stat_add(&g_handshakes);
        if (w9xtls_conn_resumed(u->t)) stat_add(&g_resumed);
    } else {
        unsigned long addr;
        int r;
        if (w9xp_resolve4(host, &addr) != W9XP_OK) return W9XTLS_ERR_RESOLVE;
        r = w9xp_tcp_connect(addr, port, CLIENT_TIMEOUT_MS, &u->s);
        if (r != W9XP_OK)
            return r == W9XP_TIMEOUT ? W9XTLS_ERR_TIMEOUT : W9XTLS_ERR_CONNECT;
    }
    return W9XTLS_OK;
}

/* ---------------------------------------------------------------------- */
/* Rewriting "https://" -> "http://" in streamed bodies                   */
/* ---------------------------------------------------------------------- */

static const char PAT[] = "https://";
#define PAT_LEN 8

typedef struct { char hold[PAT_LEN]; int n; } rewriter;

static int hold_is_prefix(const rewriter *rw)
{
    int i;
    for (i = 0; i < rw->n; i++) if (lc(rw->hold[i]) != PAT[i]) return 0;
    return 1;
}

static void rw_feed(rewriter *rw, client_out *co, const char *d, size_t len)
{
    size_t i, start = 0;
    for (i = 0; i < len; i++) {
        if (rw->n == 0 && lc(d[i]) != 'h') continue;   /* fast path */
        if (rw->n == 0) {
            co_write(co, d + start, i - start);         /* flush plain run */
        }
        rw->hold[rw->n++] = d[i];
        while (rw->n > 0 && !hold_is_prefix(rw)) {
            co_write(co, rw->hold, 1);
            memmove(rw->hold, rw->hold + 1, (size_t)(rw->n - 1));
            rw->n--;
        }
        if (rw->n == PAT_LEN) { co_write(co, "http://", 7); rw->n = 0; }
        start = i + 1;
    }
    if (rw->n == 0 && start < len) co_write(co, d + start, len - start);
}

static void rw_flush(rewriter *rw, client_out *co)
{
    co_write(co, rw->hold, (size_t)rw->n);
    rw->n = 0;
}

static int is_text_type(const char *ct)
{
    static const char *const types[] = {
        "text/html", "text/css", "text/xml", "text/javascript",
        "application/xhtml+xml", "application/xml", "application/rss+xml",
        "application/atom+xml", "application/javascript",
        "application/x-javascript", NULL };
    const char *const *t;
    for (t = types; *t; t++) if (ci_prefix(ct, *t)) return 1;
    return 0;
}

/* ---------------------------------------------------------------------- */
/* Relaying a response                                                    */
/* ---------------------------------------------------------------------- */

typedef struct {
    client_out *co;
    int         upgraded;      /* fetched over TLS on the browser's behalf */
    int         headers_sent;
    int         rewrite_body;
    sbuf        hdrs;          /* collected upstream header lines         */
    rewriter    rw;
    unsigned long t_first;     /* when the response headers were complete */
    long        drained;       /* body bytes discarded after the browser left */
    int         abandoned;     /* browser hung up during the body          */
} relay;

static const char *const DROP_RESP[] = {
    "connection", "keep-alive", "proxy-connection", "transfer-encoding",
    "content-length", "strict-transport-security", "alt-svc", "upgrade",
    "content-security-policy", "content-security-policy-report-only",
    "expect-ct", "public-key-pins", "nel", "report-to", NULL };

static void emit_header(relay *rl, const char *line, int keep_length)
{
    char name[64];
    sbuf v;
    header_name(line, name, sizeof(name));
    if (!strcmp(name, "content-length")) {
        if (keep_length) { co_str(rl->co, line); co_str(rl->co, "\r\n"); }
        return;
    }
    if (name_in(name, DROP_RESP)) return;

    memset(&v, 0, sizeof(v));
    if (rl->upgraded && (!strcmp(name, "location") ||
                         !strcmp(name, "content-location") ||
                         !strcmp(name, "refresh"))) {
        sb_replace(&v, line, "https://", "http://");
    } else if (rl->upgraded && !strcmp(name, "set-cookie")) {
        /* Old browsers honor "Secure" and would never send the cookie back
         * over our http:// side, breaking logins. */
        sb_replace(&v, line, "; secure", "");
    } else {
        sb_str(&v, line);
    }
    if (v.p) { co_str(rl->co, v.p); co_str(rl->co, "\r\n"); }
    sb_free(&v);
}

static int on_header(void *user, const w9xhttp_response *resp, const char *line)
{
    relay *rl = (relay *)user;
    char status[96];
    const char *p;
    int keep_length;

    if (line != NULL) {
        sb_str(&rl->hdrs, line);
        sb_add(&rl->hdrs, "\n", 1);
        return rl->hdrs.oom;
    }

    /* All headers in: decide how to relay the body, then send them. */
    rl->rewrite_body = rl->upgraded && cfg.rewrite &&
                       is_text_type(resp->content_type) &&
                       (resp->content_encoding[0] == '\0' ||
                        ci_prefix(resp->content_encoding, "identity"));
    keep_length = !rl->rewrite_body && !resp->chunked && resp->content_length >= 0;

    sprintf(status, "HTTP/1.0 %d %.60s\r\n", resp->status,
            resp->reason[0] ? resp->reason : "OK");
    co_str(rl->co, status);
    for (p = rl->hdrs.p; p && *p; ) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        char *one = (char *)malloc(n + 1);
        if (one == NULL) return 1;
        memcpy(one, p, n); one[n] = '\0';
        emit_header(rl, one, keep_length);
        free(one);
        p += n + (nl ? 1 : 0);
    }
    co_str(rl->co, "Connection: close\r\n\r\n");
    rl->headers_sent = 1;
    rl->t_first = w9xp_ticks_ms();
    return rl->co->failed;
}

static int on_body(void *user, const char *data, int len)
{
    relay *rl = (relay *)user;
    if (!rl->co->failed) {
        if (rl->rewrite_body) rw_feed(&rl->rw, rl->co, data, (size_t)len);
        else co_write(rl->co, data, (size_t)len);
        if (!rl->co->failed) return 0;
        rl->abandoned = 1;
        return 0;              /* start draining with this chunk counted */
    }
    /* Browser gone: discard the rest so the connection can be pooled, but
     * give up (and drop the connection) if the response is large. */
    rl->drained += len;
    return rl->drained > DRAIN_LIMIT;
}

/* ---------------------------------------------------------------------- */
/* Reading the browser's request                                          */
/* ---------------------------------------------------------------------- */

typedef struct {
    char           method[16];
    char           url[4096];
    char           scheme[8];
    char           host[256];
    char           path[4096];
    unsigned short port;
    int            explicit_port;
    char          *headers;     /* points into head, CRLF-separated       */
    long           content_length;
    int            chunked;
    char          *body;
    long           body_len;
    char           head[MAX_REQ_HEAD + 1];  /* raw request head (keep last:
                                               read_request clears the rest) */
} request;

/* Returns 0 ok, else an HTTP status code to answer with (400/411/413/...). */
static int read_request(w9xp_sock s, request *rq)
{
    int n = 0, r;
    char *end = NULL, *sp1, *sp2, *line_end, *p;
    char *g_reqbuf = rq->head;        /* this request's own buffer */
    long have;

    memset(rq, 0, sizeof(*rq) - sizeof(rq->head));
    rq->content_length = -1;
    for (;;) {
        if (n >= MAX_REQ_HEAD) return 431;
        r = w9xp_tcp_recv(s, g_reqbuf + n, MAX_REQ_HEAD - n, CLIENT_TIMEOUT_MS);
        if (r <= 0) return -1;            /* client went away: no answer   */
        n += r;
        g_reqbuf[n] = '\0';
        end = strstr(g_reqbuf, "\r\n\r\n");
        if (end) { end += 4; break; }
        end = strstr(g_reqbuf, "\n\n");
        if (end) { end += 2; break; }
    }

    /* Request line. */
    line_end = strchr(g_reqbuf, '\n');
    if (line_end == NULL) return 400;
    *line_end = '\0';
    if (line_end > g_reqbuf && line_end[-1] == '\r') line_end[-1] = '\0';
    sp1 = strchr(g_reqbuf, ' ');
    if (sp1 == NULL || sp1 - g_reqbuf >= (int)sizeof(rq->method)) return 400;
    sp2 = strchr(sp1 + 1, ' ');
    if (sp2 == NULL || sp2 - sp1 - 1 >= (int)sizeof(rq->url) || sp2 == sp1 + 1) return 400;
    memcpy(rq->method, g_reqbuf, (size_t)(sp1 - g_reqbuf));
    memcpy(rq->url, sp1 + 1, (size_t)(sp2 - sp1 - 1));
    if (strncmp(sp2 + 1, "HTTP/1.", 7) != 0) return 400;

    /* Headers: the bytes between the request line and the blank line. */
    rq->headers = line_end + 1;
    end[-2] = '\0';                       /* cut at the blank line          */
    for (p = rq->headers; *p; ) {
        char *nl = strchr(p, '\n');
        char save = 0;
        if (nl) { save = *nl; *nl = '\0'; }
        if (ci_prefix(p, "content-length:")) rq->content_length = atol(header_value(p));
        if (ci_prefix(p, "transfer-encoding:") && ci_find(p, "chunked")) rq->chunked = 1;
        if (nl) { *nl = save; p = nl + 1; } else break;
    }

    if (rq->chunked) return 411;
    if (rq->content_length > MAX_REQ_BODY) return 413;
    if (rq->content_length > 0) {
        rq->body = (char *)malloc((size_t)rq->content_length);
        if (rq->body == NULL) return 413;
        have = (long)(n - (end - g_reqbuf));
        if (have > rq->content_length) have = rq->content_length;
        memcpy(rq->body, end, (size_t)have);
        while (have < rq->content_length) {
            r = w9xp_tcp_recv(s, rq->body + have,
                              (int)(rq->content_length - have > 65536 ? 65536 :
                                    rq->content_length - have), CLIENT_TIMEOUT_MS);
            if (r <= 0) return -1;
            have += r;
        }
        rq->body_len = rq->content_length;
    } else {
        rq->body_len = rq->content_length == 0 ? 0 : -1;
    }
    return 0;
}

/* Parse an absolute URL; also notes whether a port was written out. */
static int parse_target(request *rq)
{
    const char *h, *e;
    if (w9xhttp_parse_url(rq->url, rq->scheme, sizeof(rq->scheme), rq->host,
                          sizeof(rq->host), &rq->port, rq->path,
                          sizeof(rq->path)) != 0)
        return -1;
    h = strstr(rq->url, "://") + 3;
    for (e = h; *e && *e != '/' && *e != '?' && *e != '#'; e++)
        if (*e == ':') rq->explicit_port = 1;
    {   /* host names are case-insensitive; normalize for the pool key */
        char *c;
        for (c = rq->host; *c; c++) *c = lc(*c);
    }
    return 0;
}

static const char *const DROP_REQ[] = {
    "proxy-connection", "connection", "keep-alive", "accept-encoding", "te",
    "upgrade", "host", "content-length", "transfer-encoding",
    "proxy-authorization", "upgrade-insecure-requests", NULL };

/* Build the headers to send upstream from the browser's headers. */
static void build_upstream_headers(const request *rq, int upgraded, sbuf *out)
{
    const char *p = rq->headers;
    while (p && *p) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        char *line = (char *)malloc(n + 1), name[64];
        if (line == NULL) { out->oom = 1; return; }
        memcpy(line, p, n); line[n] = '\0';
        if (n > 0 && line[n - 1] == '\r') line[n - 1] = '\0';
        header_name(line, name, sizeof(name));
        if (line[0] && !name_in(name, DROP_REQ) &&
            !(cfg.user_agent && !strcmp(name, "user-agent"))) {
            if (upgraded && (!strcmp(name, "referer") || !strcmp(name, "origin"))) {
                /* The site sees its real https:// address in Referer and
                 * Origin; some sites reject cross-origin-looking requests. */
                const char *v = header_value(line);
                sb_add(out, line, (size_t)(v - line));
                if (ci_prefix(v, "http://")) { sb_str(out, "https://"); sb_str(out, v + 7); }
                else sb_str(out, v);
            } else {
                sb_str(out, line);
            }
            sb_str(out, "\r\n");
        }
        free(line);
        p += n + (nl ? 1 : 0);
    }
    if (cfg.user_agent) {
        sb_str(out, "User-Agent: ");
        sb_str(out, cfg.user_agent);
        sb_str(out, "\r\n");
    }
    sb_str(out, "Accept-Encoding: identity\r\n");
}

/* ---------------------------------------------------------------------- */
/* Status page                                                            */
/* ---------------------------------------------------------------------- */

static void send_status(client_out *co)
{
    char buf[512];
    unsigned long up = (w9xp_ticks_ms() - g_start_ms) / 1000UL;
    unsigned long req, hs, res, reu, errs;
    int active, idle = pool_count();

    w9xp_mutex_lock(g_lock);
    req = g_requests; hs = g_handshakes; res = g_resumed; reu = g_reused;
    errs = g_errors; active = g_active;
    w9xp_mutex_unlock(g_lock);
    co_str(co, "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n"
               "Cache-Control: no-cache\r\nConnection: close\r\n\r\n");
    co_str(co, "<HTML><HEAD><TITLE>W9XPROXY</TITLE></HEAD><BODY BGCOLOR=\"#FFFFFF\">"
               "<H2>W9XPROXY " PROXY_VERSION " is running</H2>\n<TABLE BORDER=1 CELLPADDING=3>\n");
    sprintf(buf, "<TR><TD>Win9XTLS / wolfSSL</TD><TD>%s / %s</TD></TR>\n",
            w9xtls_version(), w9xtls_wolfssl_version());
    co_str(co, buf);
    sprintf(buf, "<TR><TD>Entropy pool</TD><TD>%u bits</TD></TR>\n"
                 "<TR><TD>Uptime</TD><TD>%lu s</TD></TR>\n"
                 "<TR><TD>Requests</TD><TD>%lu</TD></TR>\n"
                 "<TR><TD>TLS handshakes (resumed)</TD><TD>%lu (%lu)</TD></TR>\n"
                 "<TR><TD>Reused connections</TD><TD>%lu</TD></TR>\n"
                 "<TR><TD>Idle connections</TD><TD>%d of %d</TD></TR>\n"
                 "<TR><TD>Browser connections now</TD><TD>%d (up to %d at once)</TD></TR>\n"
                 "<TR><TD>Errors</TD><TD>%lu</TD></TR>\n",
            w9x_entropy_bits(), up, req, hs, res, reu,
            idle, POOL_SIZE, active, MAX_CLIENTS, errs);
    co_str(co, buf);
    sprintf(buf, "<TR><TD>Rewrite https links</TD><TD>%s</TD></TR>\n"
                 "<TR><TD>Plain-HTTP fallback</TD><TD>%s</TD></TR>\n"
                 "<TR><TD>Clock for certificates</TD><TD>%s",
            cfg.rewrite ? "on" : "off", cfg.fallback ? "on" : "off",
            !cfg.auto_clock ? "this PC's clock" :
            w9xtls_clock_offset() ? "internet time (SNTP)" :
            "this PC's clock, internet time if needed");
    co_str(co, buf);
    if (w9xtls_clock_offset() != 0) {
        long off = w9xtls_clock_offset(), mag = off < 0 ? -off : off;
        const char *dir = off > 0 ? "slow" : "fast";
        if (mag >= 86400L)     sprintf(buf, "; this PC's clock is %ld days %s", mag / 86400L, dir);
        else if (mag >= 3600L) sprintf(buf, "; this PC's clock is %ld hours %s", mag / 3600L, dir);
        else                   sprintf(buf, "; this PC's clock is %ld minutes %s", mag / 60L, dir);
        co_str(co, buf);
    }
    sprintf(buf, "</TD></TR>\n");
    co_str(co, buf);
    sprintf(buf, "</TABLE>\n<H3>Setup</H3><P>In Internet Explorer: <B>Tools &gt; "
                 "Internet Options &gt; Connections &gt; LAN Settings</B>, tick "
                 "<B>Use a proxy server</B>, address <TT>127.0.0.1</TT>, port "
                 "<TT>%u</TT>. Then visit sites with <TT>http://</TT> addresses; "
                 "W9XPROXY fetches them over HTTPS.</P>\n", (unsigned)cfg.port);
    co_str(co, buf);
    co_str(co, "<HR><SMALL>Win9XTLS project</SMALL></BODY></HTML>\n");
    co_flush(co);
}

/* ---------------------------------------------------------------------- */
/* One browser connection                                                 */
/* ---------------------------------------------------------------------- */

static void log_line(const request *rq, int status, const char *how,
                     long bytes, unsigned long ms)
{
    if (cfg.quiet) return;
    w9xp_mutex_lock(g_log_lock);
    printf("%s %s -> %d %s %ld bytes %lu ms\n", rq->method, rq->url, status,
           how, bytes, ms);
    fflush(stdout);
    w9xp_mutex_unlock(g_log_lock);
}

/* Where the time went: connecting (TCP + TLS handshake, 0 if reused),
 * waiting for the site's first response bytes, and transferring the body. */
static void log_timing(unsigned long t_start, unsigned long t_conn,
                       unsigned long t_first, unsigned long t_end, long bytes)
{
    unsigned long xfer;
    if (cfg.quiet || t_first == 0) return;
    xfer = t_end - t_first;
    w9xp_mutex_lock(g_log_lock);
    printf("    connect %lu ms, wait %lu ms, transfer %lu ms", t_conn - t_start,
           t_first - t_conn, xfer);
    if (xfer >= 200 && bytes > 0)
        printf(" (%lu KB/s)", (unsigned long)(bytes / 1024L) * 1000UL / xfer);
    printf("\n");
    fflush(stdout);
    w9xp_mutex_unlock(g_log_lock);
}

static void error_for_connect(client_out *co, const request *rq, int err,
                              int tls)
{
    const char *detail = w9xtls_last_error_detail();
    char msg[600];
    stat_add(&g_errors);
    switch (err) {
    case W9XTLS_ERR_VERIFY:
    case W9XTLS_ERR_CLOCK:
        sprintf(msg, "The secure connection to <B>%.200s</B> could not be "
                "verified, so the page was not loaded. W9XPROXY never falls "
                "back to an unencrypted connection when a certificate is bad.%s",
                rq->host, err != W9XTLS_ERR_CLOCK ? "" : cfg.auto_clock ?
                " The certificate is outside its validity dates, and an "
                "internet time check did not explain it: the site's "
                "certificate has probably expired." :
                " The certificate is outside its validity dates: usually the "
                "site's certificate has expired, but check that this "
                "computer's date and time are correct (or start W9XPROXY "
                "with --auto-clock to use internet time).");
        send_page(co, 502, "Bad Gateway", "Certificate problem", msg,
                  detail, rq->url);
        break;
    case W9XTLS_ERR_RESOLVE:
        send_page(co, 502, "Bad Gateway", "Site not found",
                  "The site's name could not be looked up (DNS).", detail, rq->url);
        break;
    case W9XTLS_ERR_TIMEOUT:
        send_page(co, 504, "Gateway Timeout", "Connection timed out",
                  "The site did not answer in time.", detail, rq->url);
        break;
    default:
        send_page(co, 502, "Bad Gateway",
                  tls ? "Secure connection failed" : "Connection failed",
                  "W9XPROXY could not connect to the site.", detail, rq->url);
    }
    log_line(rq, err == W9XTLS_ERR_TIMEOUT ? 504 : 502, w9xtls_strerror(err),
             co->total, 0);
}

static void handle_client(w9xp_sock cs)
{
    request rq;
    client_out *co;
    upstream u;
    relay rl;
    w9xhttp_io io;
    w9xhttp_req q;
    w9xhttp_response resp;
    sbuf extra, hosthdr;
    int st, tls, upgraded, attempt, reused = 0, err = 0, rc = -1;
    unsigned short port;
    unsigned long t_req = 0, t_conn = 0;
    const char *how = "";

    co = (client_out *)calloc(1, sizeof(*co));
    if (co == NULL) return;
    co->s = cs;
    memset(&extra, 0, sizeof(extra));
    memset(&hosthdr, 0, sizeof(hosthdr));
    memset(&u, 0, sizeof(u));
    u.s = W9XP_BAD_SOCK;
    memset(&rl, 0, sizeof(rl));
    memset(&resp, 0, sizeof(resp));

    st = read_request(cs, &rq);
    if (st < 0) goto out;                         /* client vanished       */
    t_req = w9xp_ticks_ms();
    stat_add(&g_requests);
    if (st != 0) {
        send_page(co, st, "Bad Request", "Request not supported",
                  st == 411 ? "Chunked request bodies are not supported." :
                  st == 413 ? "The request body is too large (8 MB limit)." :
                  "The browser sent a request W9XPROXY could not read.",
                  NULL, NULL);
        goto out;
    }

    if (!strcmp(rq.method, "CONNECT")) {
        stat_add(&g_errors);
        send_page(co, 501, "Not Implemented", "Use http:// addresses",
                  "This browser tried to make its own (outdated) HTTPS "
                  "connection through the proxy. Type the address with "
                  "<B>http://</B> instead of <B>https://</B>; W9XPROXY will "
                  "fetch it over modern HTTPS for you.", NULL, rq.url);
        log_line(&rq, 501, "CONNECT", co->total, 0);
        goto out;
    }

    if (strchr(rq.url, '"') != NULL) {
        /* A raw '"' is never valid in a URL; IE 3 produces such requests by
         * misreading modern HTML (e.g. "http://site/wiki/\""), and on
         * Wikipedia that fetches a 1.3 MB article each time. */
        send_page(co, 400, "Bad Request", "Invalid address",
                  "The address contains a quotation mark, which is not "
                  "allowed in web addresses.", NULL, rq.url);
        log_line(&rq, 400, "rejected", co->total, 0);
        goto out;
    }

    if (rq.url[0] == '/' || parse_target(&rq) != 0 ||
        !strcmp(rq.host, "w9xproxy")) {
        send_status(co);
        log_line(&rq, 200, "status", co->total, 0);
        goto out;
    }

    /* Decide how to reach the site. */
    if (!strcmp(rq.scheme, "https")) {
        tls = 1; upgraded = 1; port = rq.port;
    } else if (!rq.explicit_port && !is_ip_literal(rq.host) &&
               ((strchr(rq.host, '.') != NULL && strcmp(rq.host, "localhost") != 0) ||
                (cfg.upgrade_localhost && !strcmp(rq.host, "localhost")))) {
        tls = 1; upgraded = 1; port = cfg.https_port;
    } else {
        tls = 0; upgraded = 0; port = rq.port;
    }

    build_upstream_headers(&rq, upgraded, &extra);
    sb_str(&hosthdr, rq.host);
    if (tls ? port != 443 && port != cfg.https_port : port != 80 && port != cfg.http_port) {
        char pn[12];
        sprintf(pn, ":%u", (unsigned)port);
        sb_str(&hosthdr, pn);
    }
    if (extra.oom || hosthdr.oom) goto out;

    for (attempt = 0; attempt < 2; attempt++) {
        char key[300];
        make_key(key, tls, rq.host, port);
        reused = site_acquire(key, &u, attempt == 0);
        if (!reused) {
            err = up_open(&u, tls, rq.host, port);
            if (err == W9XTLS_ERR_CONNECT && tls && upgraded && cfg.fallback &&
                strcmp(rq.scheme, "https") != 0) {
                /* Nothing listening on 443: the site has no HTTPS. That is
                 * not a security failure, so use plain HTTP as asked. */
                site_release(key);
                tls = 0; upgraded = 0; port = cfg.http_port;
                sb_free(&extra);
                build_upstream_headers(&rq, 0, &extra);
                make_key(key, 0, rq.host, port);
                site_acquire(key, &u, 0);
                err = up_open(&u, 0, rq.host, port);
                how = "fallback-http";
            }
            if (err != W9XTLS_OK) {
                site_release(key);
                error_for_connect(co, &rq, err, tls);
                goto out;
            }
        } else {
            stat_add(&g_reused);
        }
        t_conn = w9xp_ticks_ms();

        memset(&rl, 0, sizeof(rl));
        rl.co = co;
        rl.upgraded = upgraded;
        io.read = up_read; io.write = up_write; io.ctx = &u;
        memset(&q, 0, sizeof(q));
        q.method = rq.method;
        q.host = hosthdr.p;
        q.path = rq.path;
        q.extra_headers = extra.p;
        q.body = rq.body;
        q.body_len = rq.body_len;
        rc = w9xhttp_request_ex(&io, &q, &resp, on_header, on_body, &rl);

        /* A pooled connection the server had quietly closed: retry once on a
         * fresh connection, but only if nothing reached the browser and the
         * request is safe to repeat. */
        if (rc != W9XHTTP_OK && reused && resp.status == 0 && !rl.headers_sent &&
            (!strcmp(rq.method, "GET") || !strcmp(rq.method, "HEAD"))) {
            up_close(&u);
            sb_free(&rl.hdrs);
            continue;
        }
        break;
    }

    if (rl.rewrite_body) rw_flush(&rl.rw, co);
    co_flush(co);

    if (rc != W9XHTTP_OK && !rl.headers_sent) {
        stat_add(&g_errors);
        send_page(co, 502, "Bad Gateway", "Bad response from site",
                  "The site's response could not be read.",
                  w9xhttp_strerror(rc), rq.url);
    } else if (rc != W9XHTTP_OK) {
        stat_add(&g_errors);   /* partial page already sent: just close */
    }
    if (!*how)
        how = !tls ? "http" : reused ? "https-reused" :
              w9xtls_conn_resumed(u.t) ? "https-resumed" : "https";
    w9xp_mutex_lock(g_log_lock);         /* this request's lines together */
    log_line(&rq, rl.headers_sent ? resp.status : 502, how, co->total,
             w9xp_ticks_ms() - t_req);
    log_timing(t_req, t_conn, rl.t_first, w9xp_ticks_ms(), co->total);
    if (rl.abandoned && !cfg.quiet) {    /* a note on the request above */
        printf("    browser stopped reading; %s\n",
               rc == W9XHTTP_OK && resp.keep_alive ?
               "finished the download so the connection can be reused" :
               "response too large to finish, connection dropped");
        fflush(stdout);
    }
    w9xp_mutex_unlock(g_log_lock);

    if (rc == W9XHTTP_OK && resp.keep_alive) pool_put(&u);
    else if (u.t != NULL || u.s != W9XP_BAD_SOCK) up_close(&u);
    sb_free(&rl.hdrs);

out:
    co_flush(co);
    sb_free(&extra);
    sb_free(&hosthdr);
    free(rq.body);
    free(co);
}

/* One browser connection on its own thread. */
static void client_thread(void *arg)
{
    w9xp_sock cs = *(w9xp_sock *)arg;
    free(arg);
    handle_client(cs);
    w9xp_sock_close_graceful(cs, 1000);
    w9xtls__thread_exit();          /* free this thread's error text */
    w9xp_mutex_lock(g_lock);
    g_active--;
    w9xp_mutex_unlock(g_lock);
}

/* Serve cs on a new thread, or right here if MAX_CLIENTS are already busy
 * or no thread can be started (then the next browser connection waits). */
static void serve(w9xp_sock cs)
{
    w9xp_sock *arg;
    int start = 0;

    w9xp_mutex_lock(g_lock);
    if (g_active < MAX_CLIENTS) { g_active++; start = 1; }
    w9xp_mutex_unlock(g_lock);
    if (start) {
        arg = (w9xp_sock *)malloc(sizeof(*arg));
        if (arg != NULL) {
            *arg = cs;
            if (w9xp_thread_start(client_thread, arg) == 0) return;
            free(arg);
        }
        w9xp_mutex_lock(g_lock);
        g_active--;
        w9xp_mutex_unlock(g_lock);
    }
    handle_client(cs);
    w9xp_sock_close_graceful(cs, 1000);
}

/* ---------------------------------------------------------------------- */
/* Main                                                                   */
/* ---------------------------------------------------------------------- */

static void usage(void)
{
    report(
        "W9XPROXY %s - modern HTTPS for old programs (Win9XTLS %s, wolfSSL %s)\n"
        "usage: W9XPROXY [-p PORT] [-b ADDR] [-q] [--no-rewrite] [--no-fallback]\n"
        "                [--ca FILE] [--seed FILE] [--user-agent STRING]\n"
        "                [--auto-clock] [--sntp SERVER] [--log FILE] [--per-site N]\n",
        PROXY_VERSION, w9xtls_version(), w9xtls_wolfssl_version());
}

/* For the tray icon. */
void proxy_get_stats(unsigned long *requests, int *active)
{
    w9xp_mutex_lock(g_lock);
    *requests = g_requests;
    *active = g_active;
    w9xp_mutex_unlock(g_lock);
}

void proxy_save_seed(void)
{
    if (cfg.seed) w9x_entropy_save_seedfile(cfg.seed);
}

static void accept_loop(void *arg)
{
    w9xp_sock ls = *(w9xp_sock *)arg;
    for (;;) {
        w9xp_sock cs;
        int r = w9xp_tcp_accept(ls, 5000, &cs, NULL);
        if (r == W9XP_TIMEOUT) { pool_prune(); continue; }
        if (r != W9XP_OK) continue;
        serve(cs);
    }
}

#ifdef W9XPROXY_TRAY
int proxy_main(int argc, char **argv)
#else
int main(int argc, char **argv)
#endif
{
    w9xtls_options opt;
    static w9xp_sock ls;
    int i, err;

    cfg.port = 8080;
    cfg.bind_str = "127.0.0.1";
    cfg.https_port = 443;
    cfg.http_port = 80;
    cfg.per_site = MAX_PER_SITE;
    cfg.rewrite = 1;
    cfg.fallback = 1;
    cfg.seed = "W9XTLS.RND";

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-p") && i + 1 < argc) cfg.port = (unsigned short)atoi(argv[++i]);
        else if (!strcmp(a, "-b") && i + 1 < argc) cfg.bind_str = argv[++i];
        else if (!strcmp(a, "-q")) cfg.quiet = 1;
        else if (!strcmp(a, "--no-rewrite")) cfg.rewrite = 0;
        else if (!strcmp(a, "--no-fallback")) cfg.fallback = 0;
        else if (!strcmp(a, "--seed") && i + 1 < argc) cfg.seed = argv[++i];
        else if (!strcmp(a, "--https-port") && i + 1 < argc)
            cfg.https_port = (unsigned short)atoi(argv[++i]);
        else if (!strcmp(a, "--http-port") && i + 1 < argc)
            cfg.http_port = (unsigned short)atoi(argv[++i]);
        else if (!strcmp(a, "--upgrade-localhost")) cfg.upgrade_localhost = 1;
        else if (!strcmp(a, "--auto-clock")) cfg.auto_clock = 1;
        else if (!strcmp(a, "--sntp") && i + 1 < argc) cfg.sntp = argv[++i];
        else if (!strcmp(a, "--user-agent") && i + 1 < argc) cfg.user_agent = argv[++i];
        else if (!strcmp(a, "--ca") && i + 1 < argc && cfg.n_ca < MAX_CA)
            cfg.ca[cfg.n_ca++] = argv[++i];
        else if (!strcmp(a, "--log") && i + 1 < argc) cfg.log = argv[++i];
        else if (!strcmp(a, "--per-site") && i + 1 < argc) {
            cfg.per_site = atoi(argv[++i]);
            if (cfg.per_site < 1 || cfg.per_site > 8) { usage(); return 1; }
        }
        else { usage(); return 1; }
    }
#ifdef W9XPROXY_TRAY
    if (cfg.log == NULL) cfg.quiet = 1;      /* nowhere to print to */
#endif
    if (cfg.log != NULL && freopen(cfg.log, "a", stdout) == NULL) {
        report("cannot open log file %s\n", cfg.log);
        return 1;
    }

    g_lock = w9xp_mutex_new();
    g_log_lock = w9xp_mutex_new();
    if (g_lock == NULL || g_log_lock == NULL) {
        report("out of memory\n");
        return 2;
    }
    err = w9xtls_global_init(cfg.seed);
    if (err != W9XTLS_OK) {
        report("init: %s (%s)\n", w9xtls_strerror(err),
               w9xtls_last_error_detail());
        return 2;
    }
    w9xtls_options_default(&opt);
    opt.alpn = "http/1.1";
    g_ctx = w9xtls_ctx_new(&opt);
    if (g_ctx == NULL) {
        report("context: %s\n", w9xtls_last_error_detail());
        return 2;
    }
    for (i = 0; i < cfg.n_ca; i++) {
        int r = w9xtls_ctx_add_ca_file(g_ctx, cfg.ca[i]);
        if (r < 0) {
            report("--ca %s: %s\n", cfg.ca[i], w9xtls_last_error_detail());
            return 2;
        }
    }
    {
        int r = w9xtls_ctx_add_local_cas(g_ctx);
        if (r < 0) {
            report("ROOTS.PEM: %s\n", w9xtls_last_error_detail());
            return 2;
        }
        if (r > 0) printf("Trusting %d extra root(s) from ROOTS.PEM.\n", r);
    }
    if (cfg.auto_clock) w9xtls_set_clock_mode(W9XTLS_CLOCK_AUTO, cfg.sntp);

    if (!strcmp(cfg.bind_str, "0.0.0.0")) cfg.bind_addr = 0;
    else if (w9xp_resolve4(cfg.bind_str, &cfg.bind_addr) != W9XP_OK) {
        report("bad listen address %s\n", cfg.bind_str);
        return 1;
    }
    if (w9xp_tcp_listen(cfg.bind_addr, cfg.port, 16, &ls) != W9XP_OK) {
        report("cannot listen on %s:%u (OS error %d) - is W9XPROXY already running?\n",
               cfg.bind_str, (unsigned)cfg.port, w9xp_last_os_error());
        return 2;
    }
    for (i = 0; i < POOL_SIZE; i++) g_pool[i].s = W9XP_BAD_SOCK;
    g_start_ms = w9xp_ticks_ms();

    printf("W9XPROXY %s listening on %s:%u (entropy %u bits)\n", PROXY_VERSION,
           cfg.bind_str, (unsigned)cfg.port, w9x_entropy_bits());
    printf("Set your browser's HTTP proxy to %s port %u, then use http:// addresses.\n",
           strcmp(cfg.bind_str, "0.0.0.0") ? cfg.bind_str : "this machine",
           (unsigned)cfg.port);
    if (!strcmp(cfg.bind_str, "0.0.0.0"))
        printf("WARNING: listening on all interfaces; other machines can use this proxy.\n");
#ifdef W9XPROXY_TRAY
    fflush(stdout);
    if (w9xp_thread_start(accept_loop, &ls) != 0) {
        report("cannot start the proxy thread\n");
        return 2;
    }
    return tray_run(cfg.port, strcmp(cfg.bind_str, "0.0.0.0") ? cfg.bind_str : "127.0.0.1");
#else
    printf("Status page: http://w9xproxy/   Stop with Ctrl+C.\n");
    fflush(stdout);
    accept_loop(&ls);
    return 0;                                   /* not reached */
#endif
}
