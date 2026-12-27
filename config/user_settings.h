/*
 * user_settings.h -- wolfSSL build profile for Win9XTLS
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Compiled into wolfSSL with -DWOLFSSL_USER_SETTINGS. The same profile is
 * used for the native (macOS/Linux) test build and the Windows 9x build, so
 * protocol behavior you test on the Mac is the behavior you ship.
 *
 * Goals:
 *   - TLS 1.3 + TLS 1.2 client, nothing older.
 *   - Algorithms modern servers (Wikimedia, Google, Cloudflare, ...) negotiate.
 *   - Fast on a Pentium without AES instructions: ChaCha20-Poly1305 first.
 *   - No filesystem, no sockets inside wolfSSL: Win9XTLS supplies I/O
 *     callbacks and the RNG seed itself.
 *   - Thread-safe: wolfSSL's shared state (session cache, CA table, reference
 *     counts) is locked, so different connections can run on different
 *     threads. Windows: CRITICAL_SECTION (Windows 95 has it); POSIX: pthreads.
 */
#ifndef W9XTLS_USER_SETTINGS_H
#define W9XTLS_USER_SETTINGS_H

/* ---- Platform -------------------------------------------------------- */
#if defined(_WIN32) && !defined(NOMINMAX)
#define NOMINMAX                 /* windows.h min/max macros clash with wolfSSL */
#endif
#if defined(__WATCOMC__)
/* Open Watcom's <stdlib.h> always defines min()/max() macros; tell wolfSSL
 * to use them rather than declare functions with the same names. */
#define WOLFSSL_HAVE_MIN
#define WOLFSSL_HAVE_MAX
#endif
/* Not SINGLE_THREADED (see above). No atomics API: Windows 95 lacks
 * InterlockedCompareExchange, and plain mutexes are fast enough here. */
#define WOLFSSL_NO_ATOMICS
#if defined(__WATCOMC__)
/* wolfSSL's Open Watcom thread types need uintptr_t, which its headers don't
 * provide there; supply them. (wolfSSL only needs mutexes from us; its own
 * thread helper is compiled but never used.) */
#  define WOLFSSL_USER_THREADING
#  ifndef __ASSEMBLER__
typedef unsigned int  THREAD_RETURN;
typedef unsigned long THREAD_TYPE;   /* a pointer-sized handle */
#  endif
#  define WOLFSSL_THREAD __stdcall   /* what _beginthreadex expects */
#  define INVALID_THREAD_VAL ((THREAD_TYPE)-1)
#endif
#define NO_FILESYSTEM            /* CAs are loaded from memory              */
#define WOLFSSL_USER_IO          /* we install recv/send callbacks          */
#define NO_WRITEV
#define NO_MAIN_DRIVER
#define WOLFSSL_IGNORE_FILE_WARN /* lets the Makefile glob all .c files     */
#define NO_WOLFSSL_SERVER        /* client only: smaller, fewer code paths  */
#define USER_TICKS               /* LowResTimer() comes from the platform
                                    layer (wolfSSL's Windows version needs
                                    headers this lean profile never pulls in) */
#define WOLFSSL_32BIT_MILLI_TIME /* TimeNowInMilliseconds() (TLS 1.3 ticket
                                    age) is also supplied by the platform
                                    layer, as a 32-bit GetTickCount value   */

/* ---- Protocol -------------------------------------------------------- */
#define WOLFSSL_TLS13
#define NO_OLD_TLS               /* drop TLS 1.0 / 1.1                      */
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_SNI                 /* mandatory for shared hosting / CDNs     */
#define HAVE_ALPN
#define HAVE_EXTENDED_MASTER
#define HAVE_ENCRYPT_THEN_MAC
#define HAVE_HKDF
#define WOLFSSL_ALT_CERT_CHAINS  /* accept valid alternate/cross-signed paths */
#define WOLFSSL_IP_ALT_NAME      /* match https://<IP>/ against IP SANs      */
#define HAVE_SESSION_TICKET      /* resumption: TLS 1.3 PSK tickets and
                                    TLS 1.2 RFC 5077 tickets               */
#define SMALL_SESSION_CACHE      /* Win9XTLS keeps its own per-context
                                    session copies; wolfSSL's internal
                                    cache only needs to be tiny            */

/* ---- Ciphers & hashes ------------------------------------------------ */
#define HAVE_CHACHA
#define HAVE_POLY1305
#define HAVE_AESGCM
#define GCM_TABLE_4BIT           /* reasonable speed/size trade on a P5     */
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512

/* ---- Public key ------------------------------------------------------ */
#define HAVE_ECC
#define ECC_SHAMIR
#define ECC_TIMING_RESISTANT
#define HAVE_CURVE25519          /* X25519 key share                        */
#define WC_RSA_PSS               /* required for RSA signatures in TLS 1.3  */
#define WC_RSA_BLINDING
#define TFM_TIMING_RESISTANT

/* ---- Big-number math --------------------------------------------------
 * sp_int with the 32-bit C implementations; no assembly, so the same code
 * builds with Open Watcom, MinGW and native gcc/clang. */
#define WOLFSSL_SP_MATH_ALL
#define WOLFSSL_HAVE_SP_RSA
#define WOLFSSL_HAVE_SP_ECC
#define WOLFSSL_SP_384
#define SP_INT_BITS 4096         /* 4096-bit RSA roots exist in the wild    */
#define WOLFSSL_SP_NO_DYN_STACK  /* no C99 VLAs: Open Watcom lacks them     */

/* ---- Things we never need ------------------------------------------- */
#define NO_DSA
#define NO_DH
#define NO_RC4
#define NO_MD4
#define NO_DES3
#define NO_PSK
#define NO_PWDBASED
#define NO_PKCS12
#define NO_PKCS8
#define WOLFSSL_NO_SHAKE128
#define WOLFSSL_NO_SHAKE256

/* ---- Random numbers ---------------------------------------------------
 * wolfSSL's Hash-DRBG is seeded from Win9XTLS's entropy pool
 * (src/w9x_entropy.c), which mixes CryptoAPI (when present), timer jitter,
 * system state, user input events and a persistent seed file. */
#define HAVE_HASHDRBG
#define CUSTOM_RAND_GENERATE_SEED w9xtls_rng_seed
#ifndef __ASSEMBLER__
extern int w9xtls_rng_seed(unsigned char *output, unsigned int sz);
#endif

/* ---- Diagnostics ----------------------------------------------------- */
/* Keep error strings: they are invaluable when debugging on real hardware.
 * Define W9XTLS_TINY to strip them. */
#ifdef W9XTLS_TINY
#  define NO_ERROR_STRINGS
#endif

#endif /* W9XTLS_USER_SETTINGS_H */
