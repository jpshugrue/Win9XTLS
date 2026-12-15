/*
 * fuzz_http.c -- fuzz the HTTP/1.1 response parser (w9x_http.c).
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * The input is what the server sends. Its first byte picks how the bytes
 * are split across reads (1 to 256 bytes at a time), so buffer boundaries
 * inside status lines, headers and chunk sizes get exercised too.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "w9x_http.h"

typedef struct feed {
    const uint8_t *data;
    size_t len, pos;
    int step;
} feed;

static int f_read(void *ctx, void *buf, int len)
{
    feed *f = (feed *)ctx;
    size_t n = f->len - f->pos;
    if (n == 0) return 0;
    if (n > (size_t)f->step) n = (size_t)f->step;
    if (n > (size_t)len) n = (size_t)len;
    memcpy(buf, f->data + f->pos, n);
    f->pos += n;
    return (int)n;
}

static int f_write(void *ctx, const void *buf, int len)
{
    (void)ctx; (void)buf;
    return len;                 /* the request goes nowhere */
}

static int on_header(void *user, const w9xhttp_response *r, const char *line)
{
    (void)r;
    if (line) *(size_t *)user += strlen(line);
    return 0;
}

static int on_body(void *user, const char *data, int len)
{
    volatile unsigned sum = 0;
    int i;
    (void)user;
    for (i = 0; i < len; i++) sum += (unsigned char)data[i];
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    feed f;
    w9xhttp_io io;
    w9xhttp_req q;
    w9xhttp_response resp;
    size_t hdr_bytes = 0;

    if (size < 1) return 0;
    f.step = (data[0] % 255) + 1;
    f.data = data + 1;
    f.len = size - 1;
    f.pos = 0;
    io.read = f_read; io.write = f_write; io.ctx = &f;
    memset(&q, 0, sizeof(q));
    q.method = (data[0] & 0x80) ? "HEAD" : "GET";
    q.host = "example.com";
    q.path = "/";
    q.body_len = -1;
    w9xhttp_request_ex(&io, &q, &resp, on_header, on_body, &hdr_bytes);
    return 0;
}
