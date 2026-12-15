/*
 * fuzz_url.c -- fuzz the URL parser (w9xhttp_parse_url), which also parses
 * redirect targets chosen by servers.
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "w9x_http.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *url, scheme[16], host[256], path[2048];
    unsigned short port;
    if (size > 4096) return 0;
    url = (char *)malloc(size + 1);
    if (url == NULL) return 0;
    memcpy(url, data, size);
    url[size] = '\0';
    w9xhttp_parse_url(url, scheme, sizeof(scheme), host, sizeof(host), &port,
                      path, sizeof(path));
    /* and with tiny buffers */
    w9xhttp_parse_url(url, scheme, 2, host, 2, &port, path, 2);
    free(url);
    return 0;
}
