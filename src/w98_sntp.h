/*
 * w98_sntp.h -- minimal SNTP (RFC 4330) clock check.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Certificate validation needs a roughly correct clock, and vintage PCs
 * rarely have one. This asks a time server (plain UDP port 123, no TLS) how
 * far off the local clock is, so applications can warn the user or fix it.
 * It is advisory: SNTP is unauthenticated, so never use it to *override*
 * certificate validity silently.
 */
#ifndef W98_SNTP_H
#define W98_SNTP_H

#ifdef __cplusplus
extern "C" {
#endif

#define W98SNTP_OK        0
#define W98SNTP_ERR_DNS  (-1)
#define W98SNTP_ERR_NET  (-2)
#define W98SNTP_ERR_TIME (-3)   /* no reply in time                      */
#define W98SNTP_ERR_BAD  (-4)   /* malformed / unsynchronised / spoofed  */

/* Query `server` (default "pool.ntp.org" if NULL) on `port` (0 = 123).
 * On success *server_unix is the server's time (seconds since 1970) and
 * *offset_s is server time minus local time (positive: local clock slow). */
int w98sntp_query(const char *server, unsigned short port,
                  unsigned long timeout_ms, long *server_unix, long *offset_s);

const char *w98sntp_strerror(int err);

#ifdef __cplusplus
}
#endif
#endif
