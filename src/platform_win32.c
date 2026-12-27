/*
 * platform_win32.c -- Windows 95/98/ME (and NT4+) implementation.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Rules for this file:
 *   - ANSI ("A") APIs only. Most "W" APIs are stubs on Windows 9x.
 *   - Only functions present in the Windows 95 (with Winsock 2), 98 and ME
 *     versions of KERNEL32,
 *     USER32, ADVAPI32 and WS2_32. Anything newer is loaded with
 *     GetProcAddress and treated as optional.
 *   - No getaddrinfo/inet_pton/WSAPoll (XP+).
 * scripts/check_win9x_imports.py enforces most of this on the built .exe.
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>
#include <process.h>        /* _beginthreadex: C runtime per-thread setup */

#include "w9x_platform.h"
#include "w9x_entropy.h"

#ifndef TCP_NODELAY
#define TCP_NODELAY 0x0001
#endif

/* ---------------------------------------------------------------------- */
/* Networking                                                             */
/* ---------------------------------------------------------------------- */

static int g_wsa_started;

int w9xp_net_init(void)
{
    WSADATA wsa;
    if (g_wsa_started) return W9XP_OK;
    /* Winsock 2.2 ships with Windows 98; Windows 95 needs the WS2 update. */
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        if (WSAStartup(MAKEWORD(1, 1), &wsa) != 0)
            return W9XP_ERR;
    }
    g_wsa_started = 1;
    return W9XP_OK;
}

void w9xp_net_cleanup(void)
{
    if (g_wsa_started) { WSACleanup(); g_wsa_started = 0; }
}

int w9xp_last_os_error(void)
{
    return WSAGetLastError();
}

int w9xp_resolve4(const char *host, unsigned long *addr_be)
{
    unsigned long a;
    struct hostent *he;

    if (host == NULL || addr_be == NULL) return W9XP_ERR;
    a = inet_addr(host);
    if (a != INADDR_NONE) { *addr_be = a; return W9XP_OK; }

    he = gethostbyname(host);          /* blocking; fine for our use      */
    if (he == NULL || he->h_addrtype != AF_INET || he->h_length != 4 ||
        he->h_addr_list == NULL || he->h_addr_list[0] == NULL)
        return W9XP_RESOLVE;
    memcpy(&a, he->h_addr_list[0], 4);
    *addr_be = a;
    return W9XP_OK;
}

static int wait_sock(SOCKET s, int for_write, unsigned long timeout_ms)
{
    fd_set fds, efds;
    struct timeval tv;
    int r;

    FD_ZERO(&fds); FD_SET(s, &fds);
    FD_ZERO(&efds); FD_SET(s, &efds);
    tv.tv_sec = (long)(timeout_ms / 1000);
    tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
    r = select(0, for_write ? NULL : &fds, for_write ? &fds : NULL, &efds,
               timeout_ms ? &tv : NULL);
    if (r == 0) return W9XP_TIMEOUT;
    if (r == SOCKET_ERROR) return W9XP_ERR;
    if (FD_ISSET(s, &efds)) return W9XP_ERR;  /* connect failure on Win32 */
    return W9XP_OK;
}

int w9xp_tcp_connect(unsigned long addr_be, unsigned short port,
                     unsigned long timeout_ms, w9xp_sock *out)
{
    SOCKET s;
    struct sockaddr_in sa;
    u_long nb = 1;
    int r, one = 1;

    *out = W9XP_BAD_SOCK;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return W9XP_ERR;

    /* Windows 9x defaults to an ~8 KB TCP receive window, which caps
     * downloads at window/round-trip (about 30 KB/s at 250 ms). Ask for
     * 64 KB before connecting so the window is offered in the SYN. */
    {
        int rcv = 65535;
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&rcv, sizeof(rcv));
    }

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = addr_be;

    ioctlsocket(s, FIONBIO, &nb);
    r = connect(s, (struct sockaddr *)&sa, sizeof(sa));
    if (r == SOCKET_ERROR) {
        int e = WSAGetLastError();
        if (e != WSAEWOULDBLOCK && e != WSAEINPROGRESS) {
            closesocket(s);
            return W9XP_ERR;
        }
        r = wait_sock(s, 1, timeout_ms);
        if (r != W9XP_OK) { closesocket(s); return r; }
        {
            int soerr = 0, len = sizeof(soerr);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&soerr, &len) != 0
                || soerr != 0) {
                closesocket(s);
                return W9XP_ERR;
            }
        }
    }
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    *out = (w9xp_sock)s;
    return W9XP_OK;
}

int w9xp_tcp_send(w9xp_sock sk, const void *buf, int len,
                  unsigned long timeout_ms)
{
    SOCKET s = (SOCKET)sk;
    int r = wait_sock(s, 1, timeout_ms);
    if (r != W9XP_OK) return r;
    r = send(s, (const char *)buf, len, 0);
    if (r == SOCKET_ERROR) return W9XP_ERR;
    return r;
}

int w9xp_tcp_recv(w9xp_sock sk, void *buf, int len, unsigned long timeout_ms)
{
    SOCKET s = (SOCKET)sk;
    int r = wait_sock(s, 0, timeout_ms);
    if (r != W9XP_OK) return r;
    r = recv(s, (char *)buf, len, 0);
    if (r == 0) return W9XP_CLOSED;
    if (r == SOCKET_ERROR) {
        int e = WSAGetLastError();
        if (e == WSAECONNRESET || e == WSAECONNABORTED) return W9XP_CLOSED;
        return W9XP_ERR;
    }
    return r;
}

void w9xp_sock_close(w9xp_sock sk)
{
    if (sk != W9XP_BAD_SOCK) closesocket((SOCKET)sk);
}

void w9xp_sock_close_graceful(w9xp_sock s, unsigned long linger_ms)
{
    char junk[512];
    unsigned long start = w9xp_ticks_ms();
    if (s == W9XP_BAD_SOCK) return;
    shutdown((SOCKET)s, 1);   /* SD_SEND */
    while (w9xp_ticks_ms() - start < linger_ms) {
        int r = wait_sock((SOCKET)s, 0, 100);
        if (r == W9XP_TIMEOUT) continue;
        if (r != W9XP_OK) break;
        if (recv((SOCKET)s, junk, sizeof(junk), 0) <= 0) break;     /* peer closed (or error): done */
    }
    w9xp_sock_close(s);
}

int w9xp_sock_readable(w9xp_sock sk)
{
    fd_set fds;
    struct timeval tv;
    int r;
    FD_ZERO(&fds); FD_SET((SOCKET)sk, &fds);
    tv.tv_sec = 0; tv.tv_usec = 0;
    r = select(0, &fds, NULL, NULL, &tv);
    if (r == SOCKET_ERROR) return W9XP_ERR;
    return r > 0 ? 1 : 0;
}

int w9xp_tcp_listen(unsigned long bind_addr_be, unsigned short port,
                    int backlog, w9xp_sock *out)
{
    SOCKET s;
    struct sockaddr_in sa;

    *out = W9XP_BAD_SOCK;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return W9XP_ERR;
    /* No SO_REUSEADDR: on Windows it lets another program steal the port. */
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = bind_addr_be;
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) == SOCKET_ERROR ||
        listen(s, backlog) == SOCKET_ERROR) {
        closesocket(s);
        return W9XP_ERR;
    }
    *out = (w9xp_sock)s;
    return W9XP_OK;
}

int w9xp_tcp_accept(w9xp_sock ls, unsigned long timeout_ms,
                    w9xp_sock *out, unsigned long *peer_addr_be)
{
    struct sockaddr_in sa;
    int len = sizeof(sa), r, one = 1;
    SOCKET c;

    *out = W9XP_BAD_SOCK;
    r = wait_sock((SOCKET)ls, 0, timeout_ms);
    if (r != W9XP_OK) return r;
    c = accept((SOCKET)ls, (struct sockaddr *)&sa, &len);
    if (c == INVALID_SOCKET) return W9XP_ERR;
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    if (peer_addr_be) *peer_addr_be = sa.sin_addr.s_addr;
    *out = (w9xp_sock)c;
    return W9XP_OK;
}

int w9xp_udp_open(w9xp_sock *out)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) { *out = W9XP_BAD_SOCK; return W9XP_ERR; }
    *out = (w9xp_sock)s;
    return W9XP_OK;
}

int w9xp_udp_sendto(w9xp_sock sk, unsigned long addr_be, unsigned short port,
                    const void *buf, int len)
{
    struct sockaddr_in sa;
    int r;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = addr_be;
    r = sendto((SOCKET)sk, (const char *)buf, len, 0,
               (struct sockaddr *)&sa, sizeof(sa));
    return r == SOCKET_ERROR ? W9XP_ERR : r;
}

int w9xp_udp_recv(w9xp_sock sk, void *buf, int len, unsigned long timeout_ms)
{
    int r = wait_sock((SOCKET)sk, 0, timeout_ms);
    if (r != W9XP_OK) return r;
    r = recv((SOCKET)sk, (char *)buf, len, 0);
    return r == SOCKET_ERROR ? W9XP_ERR : r;
}

/* ---------------------------------------------------------------------- */
/* Clocks                                                                 */
/* ---------------------------------------------------------------------- */

unsigned long w9xp_ticks_ms(void)
{
    return (unsigned long)GetTickCount();
}

unsigned long w9xp_ticks_us(void)
{
    static LARGE_INTEGER freq;      /* 0 = not asked yet; -1 = no counter */
    LARGE_INTEGER now;
    if (freq.QuadPart == 0 && !QueryPerformanceFrequency(&freq))
        freq.QuadPart = -1;
    if (freq.QuadPart <= 0 || !QueryPerformanceCounter(&now))
        return (unsigned long)GetTickCount() * 1000UL;
    return (unsigned long)((now.QuadPart / freq.QuadPart) * 1000000 +
                           (now.QuadPart % freq.QuadPart) * 1000000 / freq.QuadPart);
}

long w9xp_unix_time(void)
{
    return (long)time(NULL);
}

unsigned int LowResTimer(void)
{
    return (unsigned int)(GetTickCount() / 1000UL);
}

/* wolfSSL (USER_TICKS + WOLFSSL_32BIT_MILLI_TIME): millisecond clock used
 * for the TLS 1.3 ticket age. Only differences matter; wrapping is fine. */
unsigned int TimeNowInMilliseconds(void)
{
    return (unsigned int)w9xp_ticks_ms();
}

/* RDTSC exists on Pentium and later, but Windows 9x also runs on a 486,
 * where RDTSC is an illegal instruction. Ask the CPU directly: first check
 * that CPUID exists (the EFLAGS.ID bit, bit 21, can be toggled), then test
 * CPUID leaf 1, EDX bit 4 (TSC). This works on every 9x release; the OS
 * helper IsProcessorFeaturePresent is not available on Windows 95. Without
 * a TSC we fall back to QueryPerformanceCounter. */
static int g_tsc_checked, g_have_tsc, g_have_qpc;

#define EFLAGS_ID 0x00200000UL
#define CPUID_EDX_TSC 0x00000010UL

#if defined(__WATCOMC__)
/* Returns the EFLAGS bits that changed when bit 21 was flipped. */
unsigned long w9x_eflags_toggle(void);
#pragma aux w9x_eflags_toggle =   \
    "pushfd"                      \
    "pop  eax"                    \
    "mov  ecx, eax"               \
    "xor  eax, 200000h"           \
    "push eax"                    \
    "popfd"                       \
    "pushfd"                      \
    "pop  eax"                    \
    "push ecx"                    \
    "popfd"                       \
    "xor  eax, ecx"               \
    value [eax] modify [ecx];
unsigned long w9x_cpuid1_edx(void);
#pragma aux w9x_cpuid1_edx =      \
    "mov  eax, 1"                 \
    0x0f 0xa2                     \
    value [edx] modify [eax ebx ecx];
unsigned long w9x_rdtsc_wat(void);
#pragma aux w9x_rdtsc_wat =       \
    0x0f 0x31                     \
    value [eax] modify [edx];
static unsigned long eflags_toggle(void) { return w9x_eflags_toggle(); }
static unsigned long cpuid1_edx(void)    { return w9x_cpuid1_edx(); }
static unsigned long read_tsc_low(void)  { return w9x_rdtsc_wat(); }

#elif defined(__GNUC__) && defined(__i386__)
static unsigned long eflags_toggle(void)
{
    unsigned long a, b;
    __asm__ __volatile__(
        "pushfl\n\t"
        "popl  %0\n\t"
        "movl  %0, %1\n\t"
        "xorl  $0x200000, %0\n\t"
        "pushl %0\n\t"
        "popfl\n\t"
        "pushfl\n\t"
        "popl  %0\n\t"
        "pushl %1\n\t"
        "popfl\n\t"
        : "=&r"(a), "=&r"(b) : : "cc");
    return a ^ b;
}
static unsigned long cpuid1_edx(void)
{
    unsigned int a = 1, b, c, d;
    __asm__ __volatile__("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d));
    (void)b; (void)c;
    return (unsigned long)d;
}
static unsigned long read_tsc_low(void)
{
    unsigned int lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    (void)hi;
    return (unsigned long)lo;
}

#elif defined(_MSC_VER) && defined(_M_IX86)
static unsigned long eflags_toggle(void)
{
    unsigned long r;
    __asm {
        pushfd
        pop  eax
        mov  ecx, eax
        xor  eax, 200000h
        push eax
        popfd
        pushfd
        pop  eax
        push ecx
        popfd
        xor  eax, ecx
        mov  r, eax
    }
    return r;
}
static unsigned long cpuid1_edx(void)
{
    unsigned long r;
    __asm {
        push ebx
        mov  eax, 1
        _emit 0x0F
        _emit 0xA2
        mov  r, edx
        pop  ebx
    }
    return r;
}
static unsigned long read_tsc_low(void)
{
    unsigned long lo;
    __asm {
        _emit 0x0F
        _emit 0x31
        mov lo, eax
    }
    return lo;
}

#else
#define W9X_NO_TSC 1
static unsigned long read_tsc_low(void) { return 0; }
#endif

static void check_counters(void)
{
    LARGE_INTEGER f;

    if (g_tsc_checked) return;
    g_tsc_checked = 1;
    g_have_qpc = QueryPerformanceFrequency(&f) && f.QuadPart != 0;
#ifndef W9X_NO_TSC
    if ((eflags_toggle() & EFLAGS_ID) != 0 && (cpuid1_edx() & CPUID_EDX_TSC) != 0)
        g_have_tsc = 1;
#endif
}

unsigned long w9xp_hires_counter(void)
{
    check_counters();
    if (g_have_tsc) return read_tsc_low();
    if (g_have_qpc) {
        LARGE_INTEGER c;
        QueryPerformanceCounter(&c);
        return (unsigned long)c.LowPart;
    }
    return (unsigned long)GetTickCount();
}

/* ---------------------------------------------------------------------- */
/* Entropy sources                                                        */
/* ---------------------------------------------------------------------- */

typedef BOOL (WINAPI *pfn_acq)(ULONG_PTR *, LPCSTR, LPCSTR, DWORD, DWORD);
typedef BOOL (WINAPI *pfn_gen)(ULONG_PTR, DWORD, BYTE *);
typedef BOOL (WINAPI *pfn_rel)(ULONG_PTR, DWORD);

#ifndef PROV_RSA_FULL
#define PROV_RSA_FULL 1
#endif
#ifndef CRYPT_VERIFYCONTEXT
#define CRYPT_VERIFYCONTEXT 0xF0000000UL
#endif

/* CryptoAPI ships with Windows 98 (and with IE on Windows 95), but its
 * generator's quality on 9x is not something we bet on alone: it is
 * credited, and still mixed with everything else. Loaded dynamically so the
 * .exe has no hard ADVAPI32 crypto imports. */
unsigned w9xp_entropy_os(void)
{
    HMODULE adv;
    pfn_acq acq; pfn_gen gen; pfn_rel rel;
    ULONG_PTR prov = 0;
    BYTE buf[32];
    unsigned credited = 0;

    adv = LoadLibraryA("ADVAPI32.DLL");
    if (adv == NULL) return 0;
    acq = (pfn_acq)GetProcAddress(adv, "CryptAcquireContextA");
    gen = (pfn_gen)GetProcAddress(adv, "CryptGenRandom");
    rel = (pfn_rel)GetProcAddress(adv, "CryptReleaseContext");
    if (acq && gen && rel &&
        acq(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        if (gen(prov, sizeof(buf), buf)) {
            w9x_entropy_add(buf, sizeof(buf), 192);
            credited = 192;
        }
        rel(prov, 0);
    }
    memset(buf, 0, sizeof(buf));
    FreeLibrary(adv);
    return credited;
}

/* System state: individually weak, collectively useful. Credited lightly. */
unsigned w9xp_entropy_system(void)
{
    struct {
        DWORD pid, tid, tick;
        FILETIME ft;
        SYSTEMTIME st;
        MEMORYSTATUS ms;
        POINT cursor;
        DWORD disk[4];
        LARGE_INTEGER qpc;
        HWND fg;
        DWORD msgtime;
        void *stack_addr;
    } s;

    memset(&s, 0, sizeof(s));
    s.pid = GetCurrentProcessId();
    s.tid = GetCurrentThreadId();
    s.tick = GetTickCount();
    GetSystemTimeAsFileTime(&s.ft);
    GetLocalTime(&s.st);
    s.ms.dwLength = sizeof(s.ms);
    GlobalMemoryStatus(&s.ms);
    GetCursorPos(&s.cursor);
    GetDiskFreeSpaceA("C:\\", &s.disk[0], &s.disk[1], &s.disk[2], &s.disk[3]);
    QueryPerformanceCounter(&s.qpc);
    s.fg = GetForegroundWindow();
    s.msgtime = (DWORD)GetMessageTime();
    s.stack_addr = (void *)&s;

    w9x_entropy_add(&s, sizeof(s), 16);
    return 16;
}

/* Timer jitter: time many tiny, cache- and interrupt-sensitive workloads and
 * keep the low bits of the deltas. A sample earns credit only if its delta
 * differs from the previous delta AND from the one before (a basic health
 * test that gives a perfectly regular emulated clock zero credit). Credit
 * is 1 bit per 4 good samples -- deliberately pessimistic. */
unsigned w9xp_entropy_jitter(unsigned samples)
{
    unsigned char batch[64];
    unsigned i, nb = 0, good = 0, credited = 0;
    unsigned long prev = 0, d1 = 0, d2 = 0;
    volatile unsigned long sink = 0;

    prev = w9xp_hires_counter();
    for (i = 0; i < samples; i++) {
        unsigned long now, d;
        unsigned j, spin = 16 + (unsigned)(prev & 15);
        for (j = 0; j < spin; j++) sink = sink * 31 + j;
        if ((i & 63) == 0) Sleep(0);   /* invite scheduler/interrupt noise */
        now = w9xp_hires_counter();
        d = now - prev;
        prev = now;
        if (d != d1 && d != d2) good++;
        d2 = d1; d1 = d;
        batch[nb++] = (unsigned char)(d ^ (d >> 8));
        if (nb == sizeof(batch)) {
            unsigned bits = good / 4;
            w9x_entropy_add(batch, nb, bits);
            credited += bits;
            nb = 0; good = 0;
        }
    }
    if (nb) {
        unsigned bits = good / 4;
        w9x_entropy_add(batch, nb, bits);
        credited += bits;
    }
    (void)sink;
    return credited;
}

int w9xp_exe_dir(char *buf, unsigned cap)
{
    char path[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, path, sizeof(path));
    char *slash;
    if (n == 0 || n >= sizeof(path)) return -1;
    path[n] = '\0';
    slash = strrchr(path, '\\');
    if (slash == NULL) return -1;
    slash[1] = '\0';
    if (strlen(path) + 1 > cap) return -1;
    strcpy(buf, path);
    return 0;
}

/* ---- Threads and locks --------------------------------------------------
 * CRITICAL_SECTIONs are recursive and exist on Windows 95. Threads start
 * through _beginthreadex so the C runtime sets up its per-thread data. */
struct w9xp_mutex { CRITICAL_SECTION cs; };

w9xp_mutex *w9xp_mutex_new(void)
{
    w9xp_mutex *m = (w9xp_mutex *)malloc(sizeof(*m));
    if (m != NULL) InitializeCriticalSection(&m->cs);
    return m;
}

void w9xp_mutex_free(w9xp_mutex *m)
{
    if (m == NULL) return;
    DeleteCriticalSection(&m->cs);
    free(m);
}

void w9xp_mutex_lock(w9xp_mutex *m)   { if (m) EnterCriticalSection(&m->cs); }
void w9xp_mutex_unlock(w9xp_mutex *m) { if (m) LeaveCriticalSection(&m->cs); }

void w9xp_sleep_ms(unsigned long ms) { Sleep((DWORD)ms); }

struct thread_start { void (*fn)(void *); void *arg; };

static unsigned __stdcall thread_main(void *p)
{
    struct thread_start ts = *(struct thread_start *)p;
    free(p);
    ts.fn(ts.arg);
    return 0;
}

int w9xp_thread_start(void (*fn)(void *arg), void *arg)
{
    unsigned id;
    unsigned long h;
    struct thread_start *ts = (struct thread_start *)malloc(sizeof(*ts));
    if (ts == NULL) return -1;
    ts->fn = fn; ts->arg = arg;
    h = (unsigned long)_beginthreadex(NULL, 0, thread_main, ts, 0, &id);
    if (h == 0) { free(ts); return -1; }
    CloseHandle((HANDLE)h);              /* detached: nobody waits for it   */
    return 0;
}

static DWORD g_tls_index = 0xFFFFFFFFUL;   /* TLS_OUT_OF_INDEXES */

int w9xp_tls_init(void)
{
    if (g_tls_index != 0xFFFFFFFFUL) return 0;
    g_tls_index = TlsAlloc();
    return g_tls_index == 0xFFFFFFFFUL ? -1 : 0;
}

void w9xp_tls_cleanup(void)
{
    if (g_tls_index == 0xFFFFFFFFUL) return;
    free(TlsGetValue(g_tls_index));      /* the calling thread's buffer;
                                            other threads' are left behind */
    TlsFree(g_tls_index);
    g_tls_index = 0xFFFFFFFFUL;
}

void *w9xp_tls_get(void)
{
    return g_tls_index == 0xFFFFFFFFUL ? NULL : TlsGetValue(g_tls_index);
}

int w9xp_tls_set(void *p)
{
    return g_tls_index != 0xFFFFFFFFUL && TlsSetValue(g_tls_index, p) ? 0 : -1;
}
