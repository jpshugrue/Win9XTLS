/*
 * platform_posix.c -- macOS / Linux implementation, used for native testing.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#if !defined(_WIN32)

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200112L
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 600          /* PTHREAD_MUTEX_RECURSIVE */
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <pthread.h>

#include "w9x_platform.h"
#include "w9x_entropy.h"

int w9xp_net_init(void) { return W9XP_OK; }
void w9xp_net_cleanup(void) { }
int w9xp_last_os_error(void) { return errno; }

int w9xp_resolve4(const char *host, unsigned long *addr_be)
{
    struct addrinfo hints, *res = NULL;
    in_addr_t a;

    if (host == NULL || addr_be == NULL) return W9XP_ERR;
    a = inet_addr(host);
    if (a != (in_addr_t)-1) { *addr_be = (unsigned long)a; return W9XP_OK; }

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || res == NULL)
        return W9XP_RESOLVE;
    *addr_be = (unsigned long)((struct sockaddr_in *)res->ai_addr)->sin_addr.s_addr;
    freeaddrinfo(res);
    return W9XP_OK;
}

static int wait_fd(int fd, int for_write, unsigned long timeout_ms)
{
    fd_set fds;
    struct timeval tv;
    int r;

    do {
        FD_ZERO(&fds); FD_SET(fd, &fds);
        tv.tv_sec = (long)(timeout_ms / 1000);
        tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
        r = select(fd + 1, for_write ? NULL : &fds, for_write ? &fds : NULL,
                   NULL, timeout_ms ? &tv : NULL);
    } while (r < 0 && errno == EINTR);
    if (r == 0) return W9XP_TIMEOUT;
    if (r < 0) return W9XP_ERR;
    return W9XP_OK;
}

int w9xp_tcp_connect(unsigned long addr_be, unsigned short port,
                     unsigned long timeout_ms, w9xp_sock *out)
{
    int fd, flags, r, one = 1;
    struct sockaddr_in sa;

    *out = W9XP_BAD_SOCK;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return W9XP_ERR;
    {
        int rcv = 65535;   /* mirrors the Win32 layer; harmless here */
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
    }

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = (in_addr_t)addr_be;

    flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    r = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (r < 0) {
        if (errno != EINPROGRESS) { close(fd); return W9XP_ERR; }
        r = wait_fd(fd, 1, timeout_ms);
        if (r != W9XP_OK) { close(fd); return r; }
        {
            int soerr = 0;
            socklen_t len = sizeof(soerr);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &len) != 0 || soerr) {
                close(fd);
                errno = soerr;
                return W9XP_ERR;
            }
        }
    }
    fcntl(fd, F_SETFL, flags);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    *out = (w9xp_sock)fd;
    return W9XP_OK;
}

int w9xp_tcp_send(w9xp_sock s, const void *buf, int len, unsigned long timeout_ms)
{
    int r = wait_fd((int)s, 1, timeout_ms);
    if (r != W9XP_OK) return r;
#ifdef MSG_NOSIGNAL
    r = (int)send((int)s, buf, (size_t)len, MSG_NOSIGNAL);
#else
    r = (int)send((int)s, buf, (size_t)len, 0);
#endif
    return r < 0 ? W9XP_ERR : r;
}

int w9xp_tcp_recv(w9xp_sock s, void *buf, int len, unsigned long timeout_ms)
{
    int r = wait_fd((int)s, 0, timeout_ms);
    if (r != W9XP_OK) return r;
    r = (int)recv((int)s, buf, (size_t)len, 0);
    if (r == 0) return W9XP_CLOSED;
    if (r < 0) return (errno == ECONNRESET) ? W9XP_CLOSED : W9XP_ERR;
    return r;
}

void w9xp_sock_close(w9xp_sock s)
{
    if (s != W9XP_BAD_SOCK) close((int)s);
}

void w9xp_sock_close_graceful(w9xp_sock s, unsigned long linger_ms)
{
    char junk[512];
    unsigned long start = w9xp_ticks_ms();
    if (s == W9XP_BAD_SOCK) return;
    shutdown((int)s, SHUT_WR);
    while (w9xp_ticks_ms() - start < linger_ms) {
        int r = wait_fd((int)s, 0, 100);
        if (r == W9XP_TIMEOUT) continue;
        if (r != W9XP_OK) break;
        if ((int)recv((int)s, junk, sizeof(junk), 0) <= 0) break;     /* peer closed (or error): done */
    }
    w9xp_sock_close(s);
}

int w9xp_sock_readable(w9xp_sock s)
{
    fd_set fds;
    struct timeval tv;
    int r;
    FD_ZERO(&fds); FD_SET((int)s, &fds);
    tv.tv_sec = 0; tv.tv_usec = 0;
    r = select((int)s + 1, &fds, NULL, NULL, &tv);
    if (r < 0) return W9XP_ERR;
    return r > 0 ? 1 : 0;
}

int w9xp_tcp_listen(unsigned long bind_addr_be, unsigned short port,
                    int backlog, w9xp_sock *out)
{
    int fd, one = 1;
    struct sockaddr_in sa;

    *out = W9XP_BAD_SOCK;
    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return W9XP_ERR;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = (in_addr_t)bind_addr_be;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(fd, backlog) < 0) {
        close(fd);
        return W9XP_ERR;
    }
    *out = (w9xp_sock)fd;
    return W9XP_OK;
}

int w9xp_tcp_accept(w9xp_sock ls, unsigned long timeout_ms,
                    w9xp_sock *out, unsigned long *peer_addr_be)
{
    struct sockaddr_in sa;
    socklen_t len = sizeof(sa);
    int r, c, one = 1;

    *out = W9XP_BAD_SOCK;
    r = wait_fd((int)ls, 0, timeout_ms);
    if (r != W9XP_OK) return r;
    c = accept((int)ls, (struct sockaddr *)&sa, &len);
    if (c < 0) return W9XP_ERR;
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    if (peer_addr_be) *peer_addr_be = (unsigned long)sa.sin_addr.s_addr;
    *out = (w9xp_sock)c;
    return W9XP_OK;
}

int w9xp_udp_open(w9xp_sock *out)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    *out = fd < 0 ? W9XP_BAD_SOCK : (w9xp_sock)fd;
    return fd < 0 ? W9XP_ERR : W9XP_OK;
}

int w9xp_udp_sendto(w9xp_sock s, unsigned long addr_be, unsigned short port,
                    const void *buf, int len)
{
    struct sockaddr_in sa;
    int r;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = (in_addr_t)addr_be;
    r = (int)sendto((int)s, buf, (size_t)len, 0, (struct sockaddr *)&sa, sizeof(sa));
    return r < 0 ? W9XP_ERR : r;
}

int w9xp_udp_recv(w9xp_sock s, void *buf, int len, unsigned long timeout_ms)
{
    int r = wait_fd((int)s, 0, timeout_ms);
    if (r != W9XP_OK) return r;
    r = (int)recv((int)s, buf, (size_t)len, 0);
    return r < 0 ? W9XP_ERR : r;
}

unsigned long w9xp_ticks_ms(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (unsigned long)tv.tv_sec * 1000UL + (unsigned long)(tv.tv_usec / 1000);
}

unsigned long w9xp_ticks_us(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (unsigned long)tv.tv_sec * 1000000UL + (unsigned long)tv.tv_usec;
}

/* Test hook, macOS/Linux builds only (the Windows platform layer has no
 * such thing): W9XTLS_TEST_CLOCK_SKEW=<seconds> pretends the system clock
 * is off by that much, to exercise the clock fallback. */
long w9xp_unix_time(void)
{
    static int checked;
    static long skew;
    if (!checked) {
        const char *e = getenv("W9XTLS_TEST_CLOCK_SKEW");
        skew = e ? atol(e) : 0;
        checked = 1;
    }
    return (long)time(NULL) + skew;
}

unsigned int LowResTimer(void)
{
    return (unsigned int)time(NULL);
}

/* wolfSSL (USER_TICKS + WOLFSSL_32BIT_MILLI_TIME): millisecond clock used
 * for the TLS 1.3 ticket age. Only differences matter; wrapping is fine. */
unsigned int TimeNowInMilliseconds(void)
{
    return (unsigned int)w9xp_ticks_ms();
}

unsigned long w9xp_hires_counter(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (unsigned long)tv.tv_sec * 1000000UL + (unsigned long)tv.tv_usec;
}

unsigned w9xp_entropy_os(void)
{
    unsigned char buf[32];
    FILE *f = fopen("/dev/urandom", "rb");
    unsigned credited = 0;
    if (f != NULL) {
        if (fread(buf, 1, sizeof(buf), f) == sizeof(buf)) {
            w9x_entropy_add(buf, sizeof(buf), 256);
            credited = 256;
        }
        fclose(f);
    }
    memset(buf, 0, sizeof(buf));
    return credited;
}

unsigned w9xp_entropy_system(void)
{
    struct { long pid; struct timeval tv; void *stack; } s;
    memset(&s, 0, sizeof(s));
    s.pid = (long)getpid();
    gettimeofday(&s.tv, NULL);
    s.stack = (void *)&s;
    w9x_entropy_add(&s, sizeof(s), 0);
    return 0;
}

unsigned w9xp_entropy_jitter(unsigned samples)
{
    unsigned char batch[64];
    unsigned i, nb = 0, good = 0, credited = 0;
    unsigned long prev, d1 = 0, d2 = 0;
    volatile unsigned long sink = 0;

    prev = w9xp_hires_counter();
    for (i = 0; i < samples; i++) {
        unsigned long now, d;
        unsigned j;
        for (j = 0; j < 64; j++) sink = sink * 31 + j;
        now = w9xp_hires_counter();
        d = now - prev; prev = now;
        if (d != d1 && d != d2) good++;
        d2 = d1; d1 = d;
        batch[nb++] = (unsigned char)(d ^ (d >> 8));
        if (nb == sizeof(batch)) {
            w9x_entropy_add(batch, nb, good / 4);
            credited += good / 4;
            nb = 0; good = 0;
        }
    }
    if (nb) { w9x_entropy_add(batch, nb, good / 4); credited += good / 4; }
    (void)sink;
    return credited;
}

#endif /* !_WIN32 */

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

int w9xp_exe_dir(char *buf, unsigned cap)
{
    char path[4096];
    char *slash;
#if defined(__APPLE__)
    uint32_t size = sizeof(path);
    if (_NSGetExecutablePath(path, &size) != 0) return -1;
#elif defined(__linux__)
    ssize_t n = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (n <= 0) return -1;
    path[n] = '\0';
#else
    return -1;
#endif
    slash = strrchr(path, '/');
    if (slash == NULL) return -1;
    slash[1] = '\0';
    if (strlen(path) + 1 > cap) return -1;
    strcpy(buf, path);
    return 0;
}

/* ---- Threads and locks -------------------------------------------------- */
struct w9xp_mutex { pthread_mutex_t m; };

w9xp_mutex *w9xp_mutex_new(void)
{
    pthread_mutexattr_t a;
    w9xp_mutex *m = (w9xp_mutex *)malloc(sizeof(*m));
    if (m == NULL) return NULL;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
    if (pthread_mutex_init(&m->m, &a) != 0) { free(m); m = NULL; }
    pthread_mutexattr_destroy(&a);
    return m;
}

void w9xp_mutex_free(w9xp_mutex *m)
{
    if (m == NULL) return;
    pthread_mutex_destroy(&m->m);
    free(m);
}

void w9xp_mutex_lock(w9xp_mutex *m)   { if (m) pthread_mutex_lock(&m->m); }
void w9xp_mutex_unlock(w9xp_mutex *m) { if (m) pthread_mutex_unlock(&m->m); }

void w9xp_sleep_ms(unsigned long ms)
{
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000UL);
    ts.tv_nsec = (long)(ms % 1000UL) * 1000000L;
    nanosleep(&ts, NULL);
}

struct thread_start { void (*fn)(void *); void *arg; };

static void *thread_main(void *p)
{
    struct thread_start ts = *(struct thread_start *)p;
    free(p);
    ts.fn(ts.arg);
    return NULL;
}

int w9xp_thread_start(void (*fn)(void *arg), void *arg)
{
    pthread_t t;
    pthread_attr_t a;
    int r;
    struct thread_start *ts = (struct thread_start *)malloc(sizeof(*ts));
    if (ts == NULL) return -1;
    ts->fn = fn; ts->arg = arg;
    pthread_attr_init(&a);
    pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    r = pthread_create(&t, &a, thread_main, ts);
    pthread_attr_destroy(&a);
    if (r != 0) { free(ts); return -1; }
    return 0;
}

static pthread_key_t g_tls_key;
static int           g_tls_ok;

int w9xp_tls_init(void)
{
    if (g_tls_ok) return 0;
    if (pthread_key_create(&g_tls_key, free) != 0) return -1;
    g_tls_ok = 1;
    return 0;
}

void w9xp_tls_cleanup(void)
{
    if (!g_tls_ok) return;
    free(pthread_getspecific(g_tls_key));   /* the calling thread's buffer */
    pthread_setspecific(g_tls_key, NULL);
    pthread_key_delete(g_tls_key);
    g_tls_ok = 0;
}

void *w9xp_tls_get(void) { return g_tls_ok ? pthread_getspecific(g_tls_key) : NULL; }

int w9xp_tls_set(void *p)
{
    return g_tls_ok && pthread_setspecific(g_tls_key, p) == 0 ? 0 : -1;
}
