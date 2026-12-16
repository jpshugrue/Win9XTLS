/*
 * w9x_sntp.h -- minimal SNTP (RFC 4330) clock check.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Certificate validation needs a roughly correct clock, and vintage PCs
 * rarely have one. This asks a time server (plain UDP port 123, no TLS) how
 * far off the local clock is, so applications can warn the user or fix it.
 * It is advisory: SNTP is unauthenticated, so never use it to *override*
 * certificate validity silently.
 */
#ifndef W9X_SNTP_H
#define W9X_SNTP_H

#ifdef __cplusplus
extern "C" {
#endif

#define W9XSNTP_OK        0
#define W9XSNTP_ERR_DNS  (-1)
#define W9XSNTP_ERR_NET  (-2)
#define W9XSNTP_ERR_TIME (-3)   /* no reply in time                      */
#define W9XSNTP_ERR_BAD  (-4)   /* malformed / unsynchronized            */
#define W9XSNTP_ERR_SPOOF (-5)  /* not an answer to our request          */

/* Query `server` (default "pool.ntp.org" if NULL) on `port` (0 = 123).
 * On success *server_unix is the server's time (seconds since 1970) and
 * *offset_s is server time minus local time (positive: local clock slow). */
int w9xsntp_query(const char *server, unsigned short port,
                  unsigned long timeout_ms, long *server_unix, long *offset_s);

/* Check one reply packet: length, that it echoes sent_tx (the 8-byte
 * transmit timestamp of our request), server mode, stratum and a non-zero
 * time. Returns W9XSNTP_OK with *server_unix set, W9XSNTP_ERR_SPOOF if it
 * isn't an answer to our request (keep waiting), or W9XSNTP_ERR_BAD. */
int w9xsntp_parse_reply(const unsigned char *resp, int n,
                        const unsigned char *sent_tx, long *server_unix);
const char *w9xsntp_strerror(int err);

#ifdef __cplusplus
}
#endif
#endif
