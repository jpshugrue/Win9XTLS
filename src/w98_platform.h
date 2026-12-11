/*
 * w98_platform.h -- the only OS-facing interface in Win98TLS.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Two implementations exist:
 *   platform_win32.c  -- Windows 95/98/ME/NT4+ (Winsock 2, ANSI APIs only)
 *   platform_posix.c  -- macOS / Linux, for fast native testing
 *
 * Everything else in the library is portable C89.
 */
#ifndef W98_PLATFORM_H
#define W98_PLATFORM_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque socket handle; -1 means "no socket". Wide enough for SOCKET. */
typedef long w98p_sock;
#define W98P_BAD_SOCK (-1L)

/* Return codes for the socket helpers. */
#define W98P_OK        0
#define W98P_ERR      (-1)
#define W98P_TIMEOUT  (-2)
#define W98P_CLOSED   (-3)
#define W98P_RESOLVE  (-4)

int  w98p_net_init(void);          /* WSAStartup on Windows; no-op on POSIX */
void w98p_net_cleanup(void);

/* Resolve host (name or dotted quad) to an IPv4 address in network order. */
int  w98p_resolve4(const char *host, unsigned long *addr_be);

/* TCP. */
int  w98p_tcp_connect(unsigned long addr_be, unsigned short port,
                      unsigned long timeout_ms, w98p_sock *out);
/* >0 bytes sent, or W98P_ERR / W98P_TIMEOUT */
int  w98p_tcp_send(w98p_sock s, const void *buf, int len,
                   unsigned long timeout_ms);
/* >0 bytes read, W98P_CLOSED on orderly close, W98P_ERR / W98P_TIMEOUT */
int  w98p_tcp_recv(w98p_sock s, void *buf, int len, unsigned long timeout_ms);
void w98p_sock_close(w98p_sock s);

/* UDP (used by SNTP). */
int  w98p_udp_open(w98p_sock *out);
int  w98p_udp_sendto(w98p_sock s, unsigned long addr_be, unsigned short port,
                     const void *buf, int len);
int  w98p_udp_recv(w98p_sock s, void *buf, int len, unsigned long timeout_ms);

/* Last OS error code, for diagnostics only. */
int  w98p_last_os_error(void);

/* Clocks. */
unsigned long w98p_ticks_ms(void);  /* monotonic-ish ms counter (may wrap)  */
long          w98p_unix_time(void); /* seconds since 1970 per system clock  */

/* Entropy sources. Each call adds what it can to the global pool via
 * w98_entropy_add() and returns the number of bits it credited. */
unsigned w98p_entropy_os(void);     /* CryptGenRandom / /dev/urandom        */
unsigned w98p_entropy_system(void); /* process, memory, disk, cursor state  */
unsigned w98p_entropy_jitter(unsigned samples); /* high-res timer jitter    */

/* wolfSSL hook (USER_TICKS): seconds counter, need not match the epoch. */
unsigned int LowResTimer(void);

/* High-resolution counter for jitter sampling (RDTSC or QPC when present). */
unsigned long w98p_hires_counter(void);

#ifdef __cplusplus
}
#endif
#endif /* W98_PLATFORM_H */
