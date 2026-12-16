/*
 * w9xbench.c -- W9XBENCH.EXE: times the cryptographic operations of a TLS
 * handshake with Win9XTLS's exact wolfSSL configuration, to see where the
 * time goes on old CPUs.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * A full handshake = one X25519 key exchange + verifying the server's
 * signature (CertificateVerify) + one signature check per certificate in
 * the chain. Which algorithms and key sizes depends on the site, so this
 * times each candidate: ECDSA P-256 / P-384 and RSA-2048 / 4096 checks.
 */
#include <stdio.h>
#include <string.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/rsa.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/chacha20_poly1305.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#define USE_CERT_BUFFERS_2048
#define USE_CERT_BUFFERS_4096
#include <wolfssl/certs_test.h>

#include "w9xtls.h"
#include "w9x_platform.h"

#define MIN_MS 1500UL           /* run each test at least this long */

/* Microsecond timer: GetTickCount moves in ~55 ms steps on Windows 9x. */
static unsigned long t_start;
static long          iters;

static unsigned long elapsed_ms(void) { return (w9xp_ticks_us() - t_start) / 1000UL; }
static void begin(void) { iters = 0; t_start = w9xp_ticks_us(); }
static int  more(void)  { return iters == 0 || elapsed_ms() < MIN_MS; }

static void report(const char *what)
{
    unsigned long us = w9xp_ticks_us() - t_start;
    if (us == 0) us = 1;
    printf("%-34s %9.2f ms each  (%ld in %lu ms)\n", what,
           (double)us / 1000.0 / (double)iters, iters, us / 1000UL);
}

static void report_rate(const char *what, unsigned long bytes)
{
    unsigned long us = w9xp_ticks_us() - t_start;
    if (us == 0) us = 1;
    printf("%-34s %9.1f KB/s\n", what, (double)bytes / 1024.0 * 1000000.0 / (double)us);
}

static void bench_ecdsa(WC_RNG *rng, int bytes, int curve, const char *name)
{
    ecc_key key;
    byte hash[48], sig[ECC_MAX_SIG_SIZE];
    word32 siglen = sizeof(sig);
    int res = 0, r;
    char label[64];

    memset(hash, 0x5A, sizeof(hash));
    wc_ecc_init(&key);
    r = wc_ecc_make_key_ex(rng, bytes, &key, curve);
    if (r == 0) r = wc_ecc_sign_hash(hash, (word32)bytes, sig, &siglen, rng, &key);
    if (r != 0) { printf("%s: setup failed (%d)\n", name, r); wc_ecc_free(&key); return; }
    begin();
    while (more()) {
        r = wc_ecc_verify_hash(sig, siglen, hash, (word32)bytes, &res, &key);
        if (r != 0 || res != 1) { printf("%s: verify failed\n", name); break; }
        iters++;
    }
    sprintf(label, "ECDSA %s signature check", name);
    report(label);
    wc_ecc_free(&key);
}

/* A client only ever does the RSA *public* operation (checking a
 * signature), so time exactly that: raw m^e mod n with the public key. */
static void bench_rsa(const byte *der, word32 der_len, const char *name)
{
    RsaKey key;
    byte in[512], out[512];
    word32 idx = 0, outlen;
    int r, sz;
    char label[64];

    wc_InitRsaKey(&key, NULL);
    r = wc_RsaPublicKeyDecode(der, &idx, &key, der_len);
    sz = r == 0 ? wc_RsaEncryptSize(&key) : 0;
    if (r != 0 || sz <= 0 || sz > (int)sizeof(in)) {
        printf("RSA-%s: setup failed (%d)\n", name, r);
        wc_FreeRsaKey(&key);
        return;
    }
    memset(in, 0x33, (size_t)sz);
    in[0] = 0x01;                              /* keep the value below n */
    begin();
    while (more()) {
        outlen = (word32)sz;
        r = wc_RsaFunction(in, (word32)sz, out, &outlen, RSA_PUBLIC_ENCRYPT, &key, NULL);
        if (r != 0) { printf("RSA-%s: public op failed (%d)\n", name, r); break; }
        iters++;
    }
    sprintf(label, "RSA-%s signature check", name);
    report(label);
    wc_FreeRsaKey(&key);
}

static void bench_x25519(WC_RNG *rng)
{
    curve25519_key a, b;
    byte secret[32];
    word32 len;
    wc_curve25519_init(&a);
    wc_curve25519_init(&b);
    wc_curve25519_make_key(rng, 32, &b);
    begin();
    while (more()) {
        wc_curve25519_make_key(rng, 32, &a);
        len = sizeof(secret);
        if (wc_curve25519_shared_secret(&a, &b, secret, &len) != 0) {
            printf("X25519 failed\n"); break;
        }
        iters++;
    }
    report("X25519 key exchange (our half)");
    wc_curve25519_free(&a);
    wc_curve25519_free(&b);
}

static void bench_bulk(void)
{
    static byte buf[16384], out[16384];
    byte key[32], iv[12], tag[16];
    wc_Sha256 sha;
    wc_Sha384 sha384;
    byte digest[48];
    unsigned long total;

    memset(key, 1, sizeof(key)); memset(iv, 2, sizeof(iv)); memset(buf, 3, sizeof(buf));
    begin(); total = 0;
    while (more()) {
        wc_ChaCha20Poly1305_Encrypt(key, iv, NULL, 0, buf, sizeof(buf), out, tag);
        total += sizeof(buf); iters++;
    }
    report_rate("ChaCha20-Poly1305 (TLS records)", total);
    begin(); total = 0;
    wc_InitSha256(&sha);
    while (more()) { wc_Sha256Update(&sha, buf, sizeof(buf)); total += sizeof(buf); iters++; }
    wc_Sha256Final(&sha, digest);
    report_rate("SHA-256", total);
    begin(); total = 0;
    wc_InitSha384(&sha384);
    while (more()) { wc_Sha384Update(&sha384, buf, sizeof(buf)); total += sizeof(buf); iters++; }
    wc_Sha384Final(&sha384, digest);
    report_rate("SHA-384", total);
}

int main(void)
{
    WC_RNG rng;
    int rc = w9xtls_global_init(NULL);      /* the RNG needs the entropy pool */
    if (rc != W9XTLS_OK) {
        printf("init failed: %s (%s)\n", w9xtls_strerror(rc), w9xtls_last_error_detail());
        return 1;
    }
    printf("W9XBENCH: Win9XTLS %s, wolfSSL %s%s\n\n", w9xtls_version(),
           w9xtls_wolfssl_version(),
#ifdef WOLFSSL_SP_4096
           ", fast RSA-4096 maths (WOLFSSL_SP_4096)"
#else
           ""
#endif
           );
    if (wc_InitRng(&rng) != 0) { printf("RNG failed\n"); return 1; }

    bench_x25519(&rng);
    bench_ecdsa(&rng, 32, ECC_SECP256R1, "P-256");
    bench_ecdsa(&rng, 48, ECC_SECP384R1, "P-384");
    bench_rsa(client_keypub_der_2048, sizeof_client_keypub_der_2048, "2048");
    bench_rsa(client_keypub_der_4096, sizeof_client_keypub_der_4096, "4096");
    bench_bulk();

    printf("\nA full handshake costs one X25519 exchange plus one signature check\n"
           "per certificate in the chain and one for the server's own signature.\n");
    wc_FreeRng(&rng);
    w9xtls_global_cleanup();
    return 0;
}
