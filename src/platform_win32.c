/*
 * platform_win32.c -- Windows 95/98/ME (and NT4+) implementation.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Rules for this file:
 *   - ANSI ("A") APIs only. Most "W" APIs are stubs on Windows 9x.
 *   - Only functions present in the Windows 98 SE versions of KERNEL32,
 *     USER32, ADVAPI32 and WS2_32. Anything newer is loaded with
 *     GetProcAddress and treated as optional.
 *   - No getaddrinfo/inet_pton/WSAPoll (XP+).
 * scripts/check_win98_imports.py enforces most of this on the built .exe.
 */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <string.h>
#include <time.h>

#include "w98_platform.h"
#include "w98_entropy.h"

#ifndef TCP_NODELAY
#define TCP_NODELAY 0x0001
#endif

/* ---------------------------------------------------------------------- */
/* Networking                                                             */
/* ---------------------------------------------------------------------- */

static int g_wsa_started;

int w98p_net_init(void)
{
    WSADATA wsa;
    if (g_wsa_started) return W98P_OK;
    /* Winsock 2.2 ships with Windows 98; Windows 95 needs the WS2 update. */
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        if (WSAStartup(MAKEWORD(1, 1), &wsa) != 0)
            return W98P_ERR;
    }
    g_wsa_started = 1;
    return W98P_OK;
}

void w98p_net_cleanup(void)
{
    if (g_wsa_started) { WSACleanup(); g_wsa_started = 0; }
}

int w98p_last_os_error(void)
{
    return WSAGetLastError();
}

int w98p_resolve4(const char *host, unsigned long *addr_be)
{
    unsigned long a;
    struct hostent *he;

    if (host == NULL || addr_be == NULL) return W98P_ERR;
    a = inet_addr(host);
    if (a != INADDR_NONE) { *addr_be = a; return W98P_OK; }

    he = gethostbyname(host);          /* blocking; fine for our use      */
    if (he == NULL || he->h_addrtype != AF_INET || he->h_length != 4 ||
        he->h_addr_list == NULL || he->h_addr_list[0] == NULL)
        return W98P_RESOLVE;
    memcpy(&a, he->h_addr_list[0], 4);
    *addr_be = a;
    return W98P_OK;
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
    if (r == 0) return W98P_TIMEOUT;
    if (r == SOCKET_ERROR) return W98P_ERR;
    if (FD_ISSET(s, &efds)) return W98P_ERR;  /* connect failure on Win32 */
    return W98P_OK;
}

int w98p_tcp_connect(unsigned long addr_be, unsigned short port,
                     unsigned long timeout_ms, w98p_sock *out)
{
    SOCKET s;
    struct sockaddr_in sa;
    u_long nb = 1;
    int r, one = 1;

    *out = W98P_BAD_SOCK;
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return W98P_ERR;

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
            return W98P_ERR;
        }
        r = wait_sock(s, 1, timeout_ms);
        if (r != W98P_OK) { closesocket(s); return r; }
        {
            int soerr = 0, len = sizeof(soerr);
            if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&soerr, &len) != 0
                || soerr != 0) {
                closesocket(s);
                return W98P_ERR;
            }
        }
    }
    nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    *out = (w98p_sock)s;
    return W98P_OK;
}

int w98p_tcp_send(w98p_sock sk, const void *buf, int len,
                  unsigned long timeout_ms)
{
    SOCKET s = (SOCKET)sk;
    int r = wait_sock(s, 1, timeout_ms);
    if (r != W98P_OK) return r;
    r = send(s, (const char *)buf, len, 0);
    if (r == SOCKET_ERROR) return W98P_ERR;
    return r;
}

int w98p_tcp_recv(w98p_sock sk, void *buf, int len, unsigned long timeout_ms)
{
    SOCKET s = (SOCKET)sk;
    int r = wait_sock(s, 0, timeout_ms);
    if (r != W98P_OK) return r;
    r = recv(s, (char *)buf, len, 0);
    if (r == 0) return W98P_CLOSED;
    if (r == SOCKET_ERROR) {
        int e = WSAGetLastError();
        if (e == WSAECONNRESET || e == WSAECONNABORTED) return W98P_CLOSED;
        return W98P_ERR;
    }
    return r;
}

void w98p_sock_close(w98p_sock sk)
{
    if (sk != W98P_BAD_SOCK) closesocket((SOCKET)sk);
}

int w98p_udp_open(w98p_sock *out)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) { *out = W98P_BAD_SOCK; return W98P_ERR; }
    *out = (w98p_sock)s;
    return W98P_OK;
}

int w98p_udp_sendto(w98p_sock sk, unsigned long addr_be, unsigned short port,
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
    return r == SOCKET_ERROR ? W98P_ERR : r;
}

int w98p_udp_recv(w98p_sock sk, void *buf, int len, unsigned long timeout_ms)
{
    int r = wait_sock((SOCKET)sk, 0, timeout_ms);
    if (r != W98P_OK) return r;
    r = recv((SOCKET)sk, (char *)buf, len, 0);
    return r == SOCKET_ERROR ? W98P_ERR : r;
}

/* ---------------------------------------------------------------------- */
/* Clocks                                                                 */
/* ---------------------------------------------------------------------- */

unsigned long w98p_ticks_ms(void)
{
    return (unsigned long)GetTickCount();
}

long w98p_unix_time(void)
{
    return (long)time(NULL);
}

unsigned int LowResTimer(void)
{
    return (unsigned int)(GetTickCount() / 1000UL);
}

/* RDTSC exists on Pentium and later. Windows 98 runs on a 486, where RDTSC
 * is an illegal instruction, so only use it when the OS says it is there.
 * IsProcessorFeaturePresent is looked up dynamically: its absence simply
 * means we fall back to QueryPerformanceCounter. */
typedef BOOL (WINAPI *pfn_ipfp)(DWORD);
#ifndef PF_RDTSC_INSTRUCTION_AVAILABLE
#define PF_RDTSC_INSTRUCTION_AVAILABLE 8
#endif

static int g_tsc_checked, g_have_tsc, g_have_qpc;

static unsigned long read_tsc_low(void);

#if defined(__WATCOMC__)
unsigned long w98_rdtsc_wat(void);
#pragma aux w98_rdtsc_wat = \
    0x0f 0x31               /* rdtsc */ \
    value [eax] modify [edx];
static unsigned long read_tsc_low(void) { return w98_rdtsc_wat(); }
#elif defined(__GNUC__) && (defined(__i386__) || defined(__x86_64__))
static unsigned long read_tsc_low(void)
{
    unsigned int lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    (void)hi;
    return (unsigned long)lo;
}
#elif defined(_MSC_VER) && defined(_M_IX86)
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
#define W98_NO_TSC 1
static unsigned long read_tsc_low(void) { return 0; }
#endif

static void check_counters(void)
{
    LARGE_INTEGER f;
    HMODULE k32;
    pfn_ipfp ipfp;

    if (g_tsc_checked) return;
    g_tsc_checked = 1;
    g_have_qpc = QueryPerformanceFrequency(&f) && f.QuadPart != 0;
#ifndef W98_NO_TSC
    k32 = GetModuleHandleA("KERNEL32.DLL");
    ipfp = k32 ? (pfn_ipfp)GetProcAddress(k32, "IsProcessorFeaturePresent")
               : NULL;
    if (ipfp != NULL && ipfp(PF_RDTSC_INSTRUCTION_AVAILABLE))
        g_have_tsc = 1;
#else
    (void)k32; (void)ipfp;
#endif
}

unsigned long w98p_hires_counter(void)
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
unsigned w98p_entropy_os(void)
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
            w98_entropy_add(buf, sizeof(buf), 192);
            credited = 192;
        }
        rel(prov, 0);
    }
    memset(buf, 0, sizeof(buf));
    FreeLibrary(adv);
    return credited;
}

/* System state: individually weak, collectively useful. Credited lightly. */
unsigned w98p_entropy_system(void)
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

    w98_entropy_add(&s, sizeof(s), 16);
    return 16;
}

/* Timer jitter: time many tiny, cache- and interrupt-sensitive workloads and
 * keep the low bits of the deltas. A sample earns credit only if its delta
 * differs from the previous delta AND from the one before (a basic health
 * test that gives a perfectly regular emulated clock zero credit). Credit
 * is 1 bit per 4 good samples -- deliberately pessimistic. */
unsigned w98p_entropy_jitter(unsigned samples)
{
    unsigned char batch[64];
    unsigned i, nb = 0, good = 0, credited = 0;
    unsigned long prev = 0, d1 = 0, d2 = 0;
    volatile unsigned long sink = 0;

    prev = w98p_hires_counter();
    for (i = 0; i < samples; i++) {
        unsigned long now, d;
        unsigned j, spin = 16 + (unsigned)(prev & 15);
        for (j = 0; j < spin; j++) sink = sink * 31 + j;
        if ((i & 63) == 0) Sleep(0);   /* invite scheduler/interrupt noise */
        now = w98p_hires_counter();
        d = now - prev;
        prev = now;
        if (d != d1 && d != d2) good++;
        d2 = d1; d1 = d;
        batch[nb++] = (unsigned char)(d ^ (d >> 8));
        if (nb == sizeof(batch)) {
            unsigned bits = good / 4;
            w98_entropy_add(batch, nb, bits);
            credited += bits;
            nb = 0; good = 0;
        }
    }
    if (nb) {
        unsigned bits = good / 4;
        w98_entropy_add(batch, nb, bits);
        credited += bits;
    }
    (void)sink;
    return credited;
}
