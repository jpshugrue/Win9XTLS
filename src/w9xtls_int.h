/*
 * w9xtls_int.h -- internal helpers shared between library source files.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef W9XTLS_INT_H
#define W9XTLS_INT_H

/* Set the text returned by w9xtls_last_error_detail(): "a: b" (b may be
 * NULL). Not exported from W9XTLS.DLL. */
void w9xtls__set_detail(const char *a, const char *b);

#endif
