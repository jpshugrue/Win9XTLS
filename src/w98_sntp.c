/*
 * w98_sntp.c -- minimal SNTP (RFC 4330) clock check.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <string.h>
#include "w98_sntp.h"
#include "w98_platform.h"

/* Seconds between 1900-01-01 (NTP epoch) and 1970-01-01 (Unix epoch). */
#define NTP_UNIX_DELTA 2208988800UL

static unsigned long get_u32(const unsigned char *p)
{
    return ((unsigned long)p[0] << 24) | ((unsigned long)p[1] << 16) |
           ((unsigned long)p[2] << 8) | (unsigned long)p[3];
}

static void put_u32(unsigned char *p, unsigned long v)
{
    p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);  p[3] = (unsigned char)v;
}

int w98sntp_query(const char *server, unsigned short port,
                  unsigned long timeout_ms, long *server_unix, long *offset_s)
{
    unsigned char req[48], resp[68];
    unsigned long addr, nonce, secs;
    long local_before, local_after, srv;
    w98p_sock s;
    int n, mode, stratum;
    unsigned long deadline_start;

    if (server == NULL) server = "pool.ntp.org";
    if (port == 0) port = 123;
    if (timeout_ms == 0) timeout_ms = 5000;

    if (w98p_resolve4(server, &addr) != W98P_OK) return W98SNTP_ERR_DNS;
    if (w98p_udp_open(&s) != W98P_OK) return W98SNTP_ERR_NET;

    memset(req, 0, sizeof(req));
    req[0] = 0x23;                       /* LI=0, VN=4, Mode=3 (client) */
    local_before = w98p_unix_time();
    /* Transmit timestamp: our time plus a random-ish fraction; the server
     * must echo it back as the originate timestamp (anti-spoofing). */
    nonce = w98p_hires_counter() ^ (w98p_ticks_ms() << 16);
    put_u32(req + 40, (unsigned long)local_before + NTP_UNIX_DELTA);
    put_u32(req + 44, nonce);

    if (w98p_udp_sendto(s, addr, port, req, sizeof(req)) != (int)sizeof(req)) {
        w98p_sock_close(s);
        return W98SNTP_ERR_NET;
    }

    deadline_start = w98p_ticks_ms();
    for (;;) {
        unsigned long elapsed = w98p_ticks_ms() - deadline_start;
        if (elapsed >= timeout_ms) { w98p_sock_close(s); return W98SNTP_ERR_TIME; }
        n = w98p_udp_recv(s, resp, sizeof(resp), timeout_ms - elapsed);
        if (n == W98P_TIMEOUT) { w98p_sock_close(s); return W98SNTP_ERR_TIME; }
        if (n < 0) { w98p_sock_close(s); return W98SNTP_ERR_NET; }
        if (n < 48) continue;
        /* Ignore anything that does not echo our transmit timestamp. */
        if (memcmp(resp + 24, req + 40, 8) != 0) continue;
        break;
    }
    w98p_sock_close(s);
    local_after = w98p_unix_time();

    mode = resp[0] & 7;
    stratum = resp[1];
    if (mode != 4 || stratum == 0 || stratum > 15 || (resp[0] >> 6) == 3)
        return W98SNTP_ERR_BAD;          /* not a server / kiss-o'-death /
                                            unsynchronised                 */
    secs = get_u32(resp + 40);           /* server transmit timestamp     */
    if (secs == 0) return W98SNTP_ERR_BAD;

    /* NTP era 0 ends in 2036: map timestamps with the top bit clear into
     * era 1 so this keeps working after 2036-02-07. */
    if (secs & 0x80000000UL) srv = (long)(secs - NTP_UNIX_DELTA);
    else                     srv = (long)(secs + (0xFFFFFFFFUL - NTP_UNIX_DELTA) + 1UL);

    if (server_unix) *server_unix = srv;
    if (offset_s) *offset_s = srv - (local_before + (local_after - local_before) / 2);
    return W98SNTP_OK;
}

const char *w98sntp_strerror(int err)
{
    switch (err) {
    case W98SNTP_OK:       return "ok";
    case W98SNTP_ERR_DNS:  return "time server name lookup failed";
    case W98SNTP_ERR_NET:  return "network error talking to time server";
    case W98SNTP_ERR_TIME: return "no reply from time server";
    case W98SNTP_ERR_BAD:  return "invalid or unsynchronised time server reply";
    default:               return "unknown SNTP error";
    }
}
