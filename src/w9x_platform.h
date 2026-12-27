/*
 * w9x_platform.h -- the only OS-facing interface in Win9XTLS.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Two implementations exist:
 *   platform_win32.c  -- Windows 95/98/ME/NT4+ (Winsock 2, ANSI APIs only)
 *   platform_posix.c  -- macOS / Linux, for fast native testing
 *
 * Everything else in the library is portable C89.
 */
#ifndef W9X_PLATFORM_H
#define W9X_PLATFORM_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque socket handle; -1 means "no socket". Wide enough for SOCKET. */
typedef long w9xp_sock;
#define W9XP_BAD_SOCK (-1L)

/* Return codes for the socket helpers. */
#define W9XP_OK        0
#define W9XP_ERR      (-1)
#define W9XP_TIMEOUT  (-2)
#define W9XP_CLOSED   (-3)
#define W9XP_RESOLVE  (-4)

int  w9xp_net_init(void);          /* WSAStartup on Windows; no-op on POSIX */
void w9xp_net_cleanup(void);

/* Resolve host (name or dotted quad) to an IPv4 address in network order. */
int  w9xp_resolve4(const char *host, unsigned long *addr_be);

/* TCP. */
int  w9xp_tcp_connect(unsigned long addr_be, unsigned short port,
                      unsigned long timeout_ms, w9xp_sock *out);
/* >0 bytes sent, or W9XP_ERR / W9XP_TIMEOUT */
int  w9xp_tcp_send(w9xp_sock s, const void *buf, int len,
                   unsigned long timeout_ms);
/* >0 bytes read, W9XP_CLOSED on orderly close, W9XP_ERR / W9XP_TIMEOUT */
int  w9xp_tcp_recv(w9xp_sock s, void *buf, int len, unsigned long timeout_ms);
void w9xp_sock_close(w9xp_sock s);
/* Server-side close: stop sending, discard any unread input for up to
 * linger_ms, then close. Closing with unread input makes the stack send a
 * reset, which can destroy the tail of a response the peer has not read yet. */
void w9xp_sock_close_graceful(w9xp_sock s, unsigned long linger_ms);

/* 1 if data (or EOF) is waiting to be read right now, 0 if not, W9XP_ERR. */
int  w9xp_sock_readable(w9xp_sock s);

/* TCP servers (used by W9XPROXY). bind_addr_be 0 = all interfaces. */
int  w9xp_tcp_listen(unsigned long bind_addr_be, unsigned short port,
                     int backlog, w9xp_sock *out);
/* Wait up to timeout_ms (0 = forever) for a client. W9XP_TIMEOUT if none. */
int  w9xp_tcp_accept(w9xp_sock listener, unsigned long timeout_ms,
                     w9xp_sock *out, unsigned long *peer_addr_be);

/* UDP (used by SNTP). */
int  w9xp_udp_open(w9xp_sock *out);
int  w9xp_udp_sendto(w9xp_sock s, unsigned long addr_be, unsigned short port,
                     const void *buf, int len);
int  w9xp_udp_recv(w9xp_sock s, void *buf, int len, unsigned long timeout_ms);

/* Last OS error code, for diagnostics only. */
int  w9xp_last_os_error(void);

/* Clocks. */
unsigned long w9xp_ticks_ms(void);  /* monotonic-ish ms counter (may wrap)  */
/* Microsecond counter for timing short intervals (wraps every ~71 minutes;
 * use differences only). Windows: QueryPerformanceCounter, because
 * GetTickCount only advances in ~55 ms steps on Windows 95/98/ME. */
unsigned long w9xp_ticks_us(void);
long          w9xp_unix_time(void); /* seconds since 1970 per system clock  */
/* Folder of the running program (the host .exe when inside a DLL), with a
 * trailing separator. Returns 0, or -1 if unknown or too long for cap. */
int           w9xp_exe_dir(char *buf, unsigned cap);

/* Entropy sources. Each call adds what it can to the global pool via
 * w9x_entropy_add() and returns the number of bits it credited. */
/* ---- Threads and locks ---------------------------------------------------
 * Windows: CRITICAL_SECTION and _beginthreadex (both on Windows 95); POSIX:
 * pthreads. Mutexes are recursive (a thread may lock one it already holds). */
typedef struct w9xp_mutex w9xp_mutex;
w9xp_mutex *w9xp_mutex_new(void);              /* NULL if out of memory     */
void        w9xp_mutex_free(w9xp_mutex *m);     /* NULL is fine              */
void        w9xp_mutex_lock(w9xp_mutex *m);     /* NULL: no-op               */
void        w9xp_mutex_unlock(w9xp_mutex *m);

void w9xp_sleep_ms(unsigned long ms);

/* Run fn(arg) on a new thread that cleans up after itself (nobody joins
 * it). Returns 0, or -1 if the thread could not be started. */
int  w9xp_thread_start(void (*fn)(void *arg), void *arg);

/* One pointer of thread-local storage for the library (the error detail
 * text). w9xp_tls_init must be called once before threads start. */
int   w9xp_tls_init(void);                      /* 0 ok, -1 failed          */
void  w9xp_tls_cleanup(void);
void *w9xp_tls_get(void);                       /* NULL until set            */
int   w9xp_tls_set(void *p);

unsigned w9xp_entropy_os(void);     /* CryptGenRandom / /dev/urandom        */
unsigned w9xp_entropy_system(void); /* process, memory, disk, cursor state  */
unsigned w9xp_entropy_jitter(unsigned samples); /* high-res timer jitter    */

/* wolfSSL hook (USER_TICKS): seconds counter, need not match the epoch. */
unsigned int LowResTimer(void);
unsigned int TimeNowInMilliseconds(void);

/* High-resolution counter for jitter sampling (RDTSC or QPC when present). */
unsigned long w9xp_hires_counter(void);

#ifdef __cplusplus
}
#endif
#endif /* W9X_PLATFORM_H */
