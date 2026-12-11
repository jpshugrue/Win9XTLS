/*
 * unit_tests.c -- tests for the portable parts of Win98TLS.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Runs natively (macOS/Linux) with no network and no wolfSSL.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "w98_sha256.h"
#include "w98_pem.h"
#include "w98_entropy.h"
#include "w98_http.h"
#include "w98_ca_bundle.h"

static int g_fail, g_pass;

#define CHECK(cond) do { if (cond) g_pass++; else { g_fail++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)

static void hex(const unsigned char *p, size_t n, char *out)
{
    static const char d[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) { out[2*i] = d[p[i] >> 4]; out[2*i+1] = d[p[i] & 15]; }
    out[2*n] = '\0';
}

/* ------------------------------------------------------------------ */
static void test_sha256(void)
{
    unsigned char md[32];
    char h[65];
    w98_sha256_ctx c;
    char *mil;
    size_t i;
    const char *abc2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";

    w98_sha256("", 0, md); hex(md, 32, h);
    CHECK(!strcmp(h, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    w98_sha256("abc", 3, md); hex(md, 32, h);
    CHECK(!strcmp(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    w98_sha256(abc2, strlen(abc2), md); hex(md, 32, h);
    CHECK(!strcmp(h, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));

    mil = (char *)malloc(1000000);
    memset(mil, 'a', 1000000);
    w98_sha256(mil, 1000000, md); hex(md, 32, h);
    CHECK(!strcmp(h, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    /* Same data in awkward pieces. */
    w98_sha256_init(&c);
    for (i = 0; i < 1000000; ) {
        size_t n = 1 + (i % 97);
        if (i + n > 1000000) n = 1000000 - i;
        w98_sha256_update(&c, mil + i, n);
        i += n;
    }
    w98_sha256_final(&c, md); hex(md, 32, h);
    CHECK(!strcmp(h, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"));
    free(mil);

    /* Lengths around the 55/56/64-byte padding boundaries. */
    {
        unsigned char a[130], b[32];
        size_t n;
        memset(a, 0x5a, sizeof(a));
        for (n = 50; n < 130; n++) {
            w98_sha256(a, n, md);
            w98_sha256_init(&c);
            w98_sha256_update(&c, a, n / 2);
            w98_sha256_update(&c, a + n / 2, n - n / 2);
            w98_sha256_final(&c, b);
            CHECK(memcmp(md, b, 32) == 0);
        }
    }
}

/* ------------------------------------------------------------------ */
static void test_base64_pem(void)
{
    unsigned char out[64];
    const char *pem =
        "junk\n-----BEGIN CERTIFICATE-----\nTWFu\n-----END CERTIFICATE-----\n"
        "-----BEGIN CERTIFICATE-----\r\nTW\r\nE=\r\n-----END CERTIFICATE-----\r\n";
    size_t pos = 0;
    long n;

    CHECK(w98_base64_decode("TWFu", 4, out, sizeof(out)) == 3 && !memcmp(out, "Man", 3));
    CHECK(w98_base64_decode("TWE=", 4, out, sizeof(out)) == 2 && !memcmp(out, "Ma", 2));
    CHECK(w98_base64_decode("TQ==", 4, out, sizeof(out)) == 1 && out[0] == 'M');
    CHECK(w98_base64_decode("T Q\n=\t=", 7, out, sizeof(out)) == 1);
    CHECK(w98_base64_decode("TQ*=", 4, out, sizeof(out)) == -1);
    CHECK(w98_base64_decode("TQ==TQ==", 8, out, sizeof(out)) == -1);
    CHECK(w98_base64_decode("TWFuTWFu", 8, out, 5) == -1);   /* overflow */

    n = w98_pem_next_cert(pem, strlen(pem), &pos, out, sizeof(out));
    CHECK(n == 3 && !memcmp(out, "Man", 3));
    n = w98_pem_next_cert(pem, strlen(pem), &pos, out, sizeof(out));
    CHECK(n == 2 && !memcmp(out, "Ma", 2));
    n = w98_pem_next_cert(pem, strlen(pem), &pos, out, sizeof(out));
    CHECK(n == 0);
    pos = 0;
    CHECK(w98_pem_next_cert("-----BEGIN CERTIFICATE-----\nTWFu", 32, &pos, out, sizeof(out)) == -1);
}

/* ------------------------------------------------------------------ */
static void test_entropy(void)
{
    unsigned char a[64], b[64], c[64];
    const char *seed = "build/posix/test_seed.rnd";
    FILE *f;
    unsigned char s1[W98_SEEDFILE_LEN], s2[W98_SEEDFILE_LEN];

    /* Deterministic for identical input. */
    w98_entropy_reset();
    w98_entropy_add("hello world, this is 32 bytes!!!", 32, 256);
    CHECK(w98_entropy_bits() == 256);
    CHECK(w98_entropy_extract(a, sizeof(a)) == 0);
    w98_entropy_reset();
    w98_entropy_add("hello world, this is 32 bytes!!!", 32, 256);
    CHECK(w98_entropy_extract(b, sizeof(b)) == 0);
    CHECK(memcmp(a, b, sizeof(a)) == 0);
    /* Ratchet: next output differs. */
    CHECK(w98_entropy_extract(c, sizeof(c)) == 0);
    CHECK(memcmp(b, c, sizeof(b)) != 0);
    /* Output blocks are not repeated within one extraction. */
    CHECK(memcmp(a, a + 32, 32) != 0);

    /* Credit can never exceed input size. */
    w98_entropy_reset();
    w98_entropy_add("x", 1, 1000);
    CHECK(w98_entropy_bits() == 8);

    /* gather() reaches the minimum on a normal OS. */
    w98_entropy_reset();
    CHECK(w98_entropy_gather() >= W98_ENTROPY_MIN_BITS);
    CHECK(w98_entropy_extract(a, 17) == 0);

    /* Seed file round trip: saved, then rewritten on load. */
    remove(seed);
    CHECK(w98_entropy_save_seedfile(seed) == 0);
    f = fopen(seed, "rb");
    CHECK(f != NULL);
    if (f) { CHECK(fread(s1, 1, sizeof(s1), f) == sizeof(s1)); fclose(f); }
    w98_entropy_reset();
    CHECK(w98_entropy_load_seedfile(seed) == 0);
    CHECK(w98_entropy_bits() >= 128);
    f = fopen(seed, "rb");
    if (f) { CHECK(fread(s2, 1, sizeof(s2), f) == sizeof(s2)); fclose(f); }
    CHECK(memcmp(s1, s2, sizeof(s1)) != 0);
    /* A truncated seed file is mixed but not credited. */
    f = fopen(seed, "wb");
    if (f) { fwrite("short", 1, 5, f); fclose(f); }
    w98_entropy_reset();
    CHECK(w98_entropy_load_seedfile(seed) == -1);
    CHECK(w98_entropy_bits() == 0);
    remove(seed);
}

/* ------------------------------------------------------------------ */
/* Fake transport: serves a scripted response in small, varying pieces
 * and records what the client wrote. */
typedef struct {
    const char *data;
    size_t len, pos;
    unsigned step;
    char written[2048];
    size_t wlen;
    int fail_read_at;   /* -1: never */
} fake_io;

static int fake_read(void *ctx, void *buf, int len)
{
    fake_io *f = (fake_io *)ctx;
    size_t n = 1 + (f->step++ % 7);
    if (f->fail_read_at >= 0 && f->pos >= (size_t)f->fail_read_at) return -1;
    if (f->pos >= f->len) return 0;
    if (n > (size_t)len) n = (size_t)len;
    if (n > f->len - f->pos) n = f->len - f->pos;
    memcpy(buf, f->data + f->pos, n);
    f->pos += n;
    return (int)n;
}

static int fake_write(void *ctx, const void *buf, int len)
{
    fake_io *f = (fake_io *)ctx;
    if (f->wlen + (size_t)len < sizeof(f->written)) {
        memcpy(f->written + f->wlen, buf, (size_t)len);
        f->wlen += (size_t)len;
        f->written[f->wlen] = '\0';
    }
    return len;
}

typedef struct { char data[1024]; size_t len; int abort_after; } sink;

static int sink_cb(void *user, const char *d, int n)
{
    sink *s = (sink *)user;
    if (s->len + (size_t)n < sizeof(s->data)) {
        memcpy(s->data + s->len, d, (size_t)n);
        s->len += (size_t)n;
        s->data[s->len] = '\0';
    }
    if (s->abort_after > 0 && s->len >= (size_t)s->abort_after) return 1;
    return 0;
}

static int run(const char *method, const char *response, w98http_response *r,
               sink *s, fake_io *f)
{
    w98http_io io;
    memset(f, 0, sizeof(*f));
    f->data = response; f->len = strlen(response); f->fail_read_at = -1;
    memset(s, 0, sizeof(*s));
    io.read = fake_read; io.write = fake_write; io.ctx = f;
    return w98http_request(&io, method, "example.org", "/a?b=c",
                           "X-Test: 1\r\n", r, sink_cb, s);
}

static void test_http(void)
{
    w98http_response r;
    sink s;
    fake_io f;
    int rc;

    rc = run("GET", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                    "Content-Type: text/plain\r\n\r\nhello", &r, &s, &f);
    CHECK(rc == W98HTTP_OK && r.status == 200 && !strcmp(s.data, "hello"));
    CHECK(r.keep_alive == 1 && r.content_length == 5 && r.body_bytes == 5);
    CHECK(!strcmp(r.content_type, "text/plain") && !strcmp(r.reason, "OK"));
    CHECK(strstr(f.written, "GET /a?b=c HTTP/1.1\r\nHost: example.org\r\n") == f.written);
    CHECK(strstr(f.written, "User-Agent: ") != NULL);
    CHECK(strstr(f.written, "X-Test: 1\r\n\r\n") != NULL);

    rc = run("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                    "4;ext=1\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n"
                    "0\r\nX-Trailer: yes\r\n\r\n", &r, &s, &f);
    CHECK(rc == W98HTTP_OK && r.chunked && !strcmp(s.data, "Wikipedia in\r\n\r\nchunks."));
    CHECK(r.keep_alive == 1);

    rc = run("GET", "HTTP/1.0 200 OK\r\n\r\nuntil close", &r, &s, &f);
    CHECK(rc == W98HTTP_OK && !strcmp(s.data, "until close") && r.keep_alive == 0);

    rc = run("HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n", &r, &s, &f);
    CHECK(rc == W98HTTP_OK && s.len == 0 && r.content_length == 999 && r.keep_alive);

    rc = run("GET", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n", &r, &s, &f);
    CHECK(rc == W98HTTP_OK && r.status == 204 && s.len == 0);

    rc = run("GET", "HTTP/1.1 301 Moved\r\nLocation:  https://x.org/y \r\n"
                    "Content-Length: 0\r\nConnection: close\r\n\r\n", &r, &s, &f);
    CHECK(rc == W98HTTP_OK && r.status == 301 && !strcmp(r.location, "https://x.org/y"));
    CHECK(r.keep_alive == 0);

    rc = run("GET", "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", &r, &s, &f);
    CHECK(rc == W98HTTP_ERR_TRUNC && r.keep_alive == 0);

    rc = run("GET", "SPDY/3 200 OK\r\n\r\n", &r, &s, &f);
    CHECK(rc == W98HTTP_ERR_PROTO);

    rc = run("GET", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", &r, &s, &f);
    CHECK(rc == W98HTTP_ERR_PROTO);

    /* Extra bytes after the body: the stream must not be reused. */
    rc = run("GET", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nokEXTRA", &r, &s, &f);
    CHECK(rc == W98HTTP_OK && !strcmp(s.data, "ok"));

    /* Body callback abort. */
    {
        w98http_io io;
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n01234567890123456789";
        memset(&f, 0, sizeof(f)); f.data = resp; f.len = strlen(resp); f.fail_read_at = -1;
        memset(&s, 0, sizeof(s)); s.abort_after = 3;
        io.read = fake_read; io.write = fake_write; io.ctx = &f;
        rc = w98http_request(&io, "GET", "h", "/", NULL, &r, sink_cb, &s);
        CHECK(rc == W98HTTP_ERR_ABORT && r.keep_alive == 0);
    }

    /* Transport error mid-body. */
    {
        w98http_io io;
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n01234567890123456789";
        memset(&f, 0, sizeof(f)); f.data = resp; f.len = strlen(resp); f.fail_read_at = 45;
        memset(&s, 0, sizeof(s));
        io.read = fake_read; io.write = fake_write; io.ctx = &f;
        rc = w98http_request(&io, "GET", "h", "/", NULL, &r, sink_cb, &s);
        CHECK(rc == W98HTTP_ERR_IO);
    }

    /* Caller-supplied User-Agent replaces the default. */
    {
        w98http_io io;
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
        memset(&f, 0, sizeof(f)); f.data = resp; f.len = strlen(resp); f.fail_read_at = -1;
        io.read = fake_read; io.write = fake_write; io.ctx = &f;
        rc = w98http_request(&io, "GET", "h", "/", "user-agent: Mine/1.0\r\n", &r, NULL, NULL);
        CHECK(rc == W98HTTP_OK && strstr(f.written, "Win98TLS/") == NULL);
    }
}

static void test_url(void)
{
    char sch[8], host[64], path[128];
    unsigned short port;

    CHECK(w98http_parse_url("https://en.wikipedia.org/w/rest.php/v1/page/Earth/bare",
          sch, 8, host, 64, &port, path, 128) == 0);
    CHECK(!strcmp(sch, "https") && !strcmp(host, "en.wikipedia.org") && port == 443);
    CHECK(!strcmp(path, "/w/rest.php/v1/page/Earth/bare"));
    CHECK(w98http_parse_url("HTTP://Host:8080", sch, 8, host, 64, &port, path, 128) == 0);
    CHECK(!strcmp(sch, "http") && port == 8080 && !strcmp(path, "/"));
    CHECK(w98http_parse_url("https://h?q=1#frag", sch, 8, host, 64, &port, path, 128) == 0);
    CHECK(!strcmp(path, "/?q=1") && !strcmp(host, "h"));
    CHECK(w98http_parse_url("https://h/p#frag", sch, 8, host, 64, &port, path, 128) == 0);
    CHECK(!strcmp(path, "/p"));
    CHECK(w98http_parse_url("ftp://h/", sch, 8, host, 64, &port, path, 128) == -1);
    CHECK(w98http_parse_url("https://:443/", sch, 8, host, 64, &port, path, 128) == -1);
    CHECK(w98http_parse_url("https://h:99999/", sch, 8, host, 64, &port, path, 128) == -1);
    CHECK(w98http_parse_url("https://u@h/", sch, 8, host, 64, &port, path, 128) == -1);
}

static void test_ca_bundle(void)
{
    unsigned i;
    CHECK(w98_ca_bundle_count >= 10);
    for (i = 0; i < w98_ca_bundle_count; i++) {
        const unsigned char *d = w98_ca_bundle_der + w98_ca_bundle_offset[i];
        /* Every root is a DER SEQUENCE with a two-byte length. */
        CHECK(d[0] == 0x30 && d[1] == 0x82);
        CHECK((unsigned)((d[2] << 8) | d[3]) + 4u == w98_ca_bundle_length[i]);
        if (i + 1 < w98_ca_bundle_count)
            CHECK(w98_ca_bundle_offset[i] + w98_ca_bundle_length[i] ==
                  w98_ca_bundle_offset[i + 1]);
    }
}

int main(void)
{
    test_sha256();
    test_base64_pem();
    test_entropy();
    test_http();
    test_url();
    test_ca_bundle();
    printf("unit tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
