/*
 * dlltest.c -- W9XDLLT.EXE: checks W9XTLS.DLL on a Windows 9x machine.
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Part 1 loads the DLL the way Visual Basic and Delphi do (LoadLibrary +
 * GetProcAddress by plain name) and checks every export is there.
 * Part 2 uses the DLL through the import library, the way a C program
 * does, and fetches a few real pages with the one-call fetch API.
 *
 * Usage: W9XDLLT [DIR]      (needs W9XTLS.DLL in the same folder or PATH)
 *        DIR is where the seed file and test download go (default: the
 *        current folder; give e.g. C:\W9XTLS when running from a CD).
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "w9xtls.h"

#define UA "User-Agent: W9XDLLT/" W9XTLS_VERSION_STRING " (Win9XTLS DLL test)\r\n"

static int pass, fail;
static char seed_path[MAX_PATH], json_path[MAX_PATH];

static void ok(int cond, const char *what)
{
    if (cond) { pass++; printf("  ok   %s\n", what); }
    else      { fail++; printf("  FAIL %s\n", what); }
}

static const char *const exports[] = {
    "w9xtls_global_init", "w9xtls_global_cleanup", "w9xtls_entropy_event",
    "w9xtls_options_default", "w9xtls_ctx_new", "w9xtls_ctx_free",
    "w9xtls_ctx_add_ca_der", "w9xtls_ctx_add_ca_pem", "w9xtls_ctx_add_ca_file",
    "w9xtls_builtin_ca_count", "w9xtls_ctx_forget_sessions", "w9xtls_connect",
    "w9xtls_read", "w9xtls_write", "w9xtls_write_all", "w9xtls_conn_alive",
    "w9xtls_close", "w9xtls_conn_version", "w9xtls_conn_cipher",
    "w9xtls_conn_handshake_ms", "w9xtls_conn_resumed", "w9xtls_fetch_mem",
    "w9xtls_fetch_file", "w9xtls_strerror", "w9xtls_last_error_detail",
    "w9xtls_version", "w9xtls_wolfssl_version", "w9xtls_abi_version",
    "w9xtls_ctx_add_local_cas", "w9xtls_ctx_set_deadline",
    "w9xtls_set_clock_mode", "w9xtls_sync_clock", "w9xtls_clock_offset",
    "w9xtls_ctx_set_keepalive", "w9xtls_ctx_set_gzip"
};

typedef const char *(__stdcall *str_fn)(void);
typedef int (__stdcall *int_fn)(void);
typedef const char *(__stdcall *strerr_fn)(int);

static void part1(void)
{
    HMODULE h;
    unsigned i, missing = 0;
    char line[128];

    printf("[1] W9XTLS.DLL loaded by name (as Visual Basic / Delphi do)\n");
    h = LoadLibraryA("W9XTLS.DLL");
    ok(h != NULL, "LoadLibrary(\"W9XTLS.DLL\")");
    if (h == NULL) {
        printf("       Windows error %lu\n", (unsigned long)GetLastError());
        return;
    }
    for (i = 0; i < sizeof(exports) / sizeof(exports[0]); i++) {
        if (GetProcAddress(h, exports[i]) == NULL) {
            printf("       missing: %s\n", exports[i]);
            missing++;
        }
    }
    sprintf(line, "all %u functions found by plain name",
            (unsigned)(sizeof(exports) / sizeof(exports[0])));
    ok(missing == 0, line);
    {
        str_fn ver = (str_fn)GetProcAddress(h, "w9xtls_version");
        int_fn abi = (int_fn)GetProcAddress(h, "w9xtls_abi_version");
        strerr_fn se = (strerr_fn)GetProcAddress(h, "w9xtls_strerror");
        if (ver && abi && se) {
            /* Called through __stdcall pointers: a calling-convention
             * mismatch would corrupt the stack and crash right here. */
            printf("       version %s, ABI %d\n", ver(), abi());
            ok(strcmp(ver(), W9XTLS_VERSION_STRING) == 0, "version matches the header");
            ok(abi() == W9XTLS_ABI_VERSION, "ABI version matches the header");
            ok(strcmp(se(W9XTLS_ERR_VERIFY), "server certificate not trusted") == 0,
               "stdcall call with an argument (w9xtls_strerror)");
        }
    }
    FreeLibrary(h);
}

static void fetch(w9xtls_ctx *ctx, const char *label, const char *url,
                  char *buf, long cap, int want_status)
{
    long len = 0;
    int st = 0, rc;
    DWORD t0 = GetTickCount();
    char line[200];

    rc = w9xtls_fetch_mem(ctx, url, UA, buf, cap, &len, &st);
    printf("       %s: rc %d, HTTP %d, %ld bytes, %lu ms\n", label, rc, st, len,
           (unsigned long)(GetTickCount() - t0));
    if (rc != W9XTLS_OK)
        printf("       %s: %s\n", w9xtls_strerror(rc), w9xtls_last_error_detail());
    sprintf(line, "%s", label);
    ok(rc == W9XTLS_OK && st == want_status, line);
}

static void part2(void)
{
    static char buf[524288];    /* www.wikipedia.org is ~120 KB */
    w9xtls_ctx *ctx;
    long len = 0;
    int st = 0, rc;

    printf("[2] W9XTLS.DLL through the import library (as C programs do)\n");
    rc = w9xtls_global_init(seed_path);
    ok(rc == W9XTLS_OK, "w9xtls_global_init");
    if (rc != W9XTLS_OK) {
        printf("       %s: %s\n", w9xtls_strerror(rc), w9xtls_last_error_detail());
        return;
    }
    printf("       %s, wolfSSL %s, %u built-in roots\n", w9xtls_version(),
           w9xtls_wolfssl_version(), w9xtls_builtin_ca_count());
    ctx = w9xtls_ctx_new(NULL);
    ok(ctx != NULL, "w9xtls_ctx_new");
    if (ctx == NULL) { w9xtls_global_cleanup(); return; }

    fetch(ctx, "fetch Wikipedia summary (full handshake)",
          "https://en.wikipedia.org/api/rest_v1/page/summary/Encarta",
          buf, sizeof(buf), 200);
    ok(strstr(buf, "\"title\"") != NULL, "response looks like JSON with a title");
    fetch(ctx, "fetch again (reuses the open connection: fastest)",
          "https://en.wikipedia.org/api/rest_v1/page/summary/Microsoft",
          buf, sizeof(buf), 200);
    fetch(ctx, "redirect wikipedia.org -> www.wikipedia.org",
          "https://wikipedia.org/", buf, sizeof(buf), 200);
    fetch(ctx, "missing page gives HTTP 404",
          "https://en.wikipedia.org/api/rest_v1/page/summary/No_such_page_W9XTLS_test_xyz",
          buf, sizeof(buf), 404);

    rc = w9xtls_fetch_mem(ctx, "https://en.wikipedia.org/wiki/Encarta", UA,
                          buf, 1000, &len, &st);
    printf("       1000-byte buffer: rc %d, full size %ld\n", rc, len);
    ok(rc == W9XTLS_ERR_BUFFER && len > 1000, "too-small buffer reports the full size");

    DeleteFileA(json_path);
    rc = w9xtls_fetch_file(ctx, "https://en.wikipedia.org/api/rest_v1/page/summary/Earth",
                           UA, json_path, &len, &st);
    printf("       to %s: rc %d, HTTP %d, %ld bytes\n", json_path, rc, st, len);
    if (rc != W9XTLS_OK)
        printf("       %s: %s\n", w9xtls_strerror(rc), w9xtls_last_error_detail());
    ok(rc == W9XTLS_OK && st == 200 && len > 100 &&
       GetFileAttributesA(json_path) != 0xFFFFFFFF, "w9xtls_fetch_file");

    rc = w9xtls_fetch_mem(ctx, "https://expired.badssl.com/", UA, buf, sizeof(buf), &len, &st);
    printf("       expired.badssl.com: %s\n", w9xtls_strerror(rc));
    ok(rc == W9XTLS_ERR_CLOCK || rc == W9XTLS_ERR_VERIFY, "expired certificate rejected");

    rc = w9xtls_fetch_mem(ctx, "http://en.wikipedia.org/", UA, buf, sizeof(buf), &len, &st);
    ok(rc == W9XTLS_ERR_URL, "plain http:// URL refused");

    {
        long off = 0;
        int n = w9xtls_ctx_add_local_cas(ctx);
        printf("       ROOTS.PEM next to W9XDLLT.EXE: %d certificate(s)\n", n);
        ok(n >= 0, "w9xtls_ctx_add_local_cas (0 = no ROOTS.PEM)");

        w9xtls_ctx_set_deadline(ctx, 1);
        rc = w9xtls_fetch_mem(ctx, "https://en.wikipedia.org/wiki/Encarta", UA,
                              buf, sizeof(buf), &len, &st);
        printf("       1 ms deadline: %s (%s)\n", w9xtls_strerror(rc),
               w9xtls_last_error_detail());
        ok(rc == W9XTLS_ERR_TIMEOUT, "an impossible deadline times out");
        w9xtls_ctx_set_deadline(ctx, 60000);
        fetch(ctx, "same page with a 60 s deadline",
              "https://en.wikipedia.org/api/rest_v1/page/summary/Encarta",
              buf, sizeof(buf), 200);
        w9xtls_ctx_set_deadline(ctx, 0);

        {
            /* gzip: Wikipedia compresses when asked; the result must be the
             * same plain text either way. */
            long zlen = 0, plen = 0;
            int zst = 0, pst = 0, rz, rp;
            static char other[524288];
            rz = w9xtls_fetch_mem(ctx, "https://en.wikipedia.org/wiki/Encarta", UA,
                                  buf, sizeof(buf), &zlen, &zst);
            w9xtls_ctx_set_gzip(ctx, 0);
            rp = w9xtls_fetch_mem(ctx, "https://en.wikipedia.org/wiki/Encarta", UA,
                                  other, sizeof(other), &plen, &pst);
            w9xtls_ctx_set_gzip(ctx, 1);
            printf("       article with gzip: %ld bytes; without: %ld bytes\n", zlen, plen);
            ok(rz == W9XTLS_OK && rp == W9XTLS_OK && zst == 200 && pst == 200 &&
               zlen > 100000 && labs(zlen - plen) < 2000 &&
               strstr(buf, "Encarta") != NULL,
               "gzip download decodes to the same page");
        }

        rc = w9xtls_sync_clock(NULL, &off);
        printf("       SNTP: %s, this PC's clock is off by %+ld s\n",
               w9xtls_strerror(rc), off);
        ok(rc == W9XTLS_OK && w9xtls_clock_offset() == off, "w9xtls_sync_clock (pool.ntp.org)");
        w9xtls_set_clock_mode(W9XTLS_CLOCK_SYSTEM, NULL);
        ok(w9xtls_clock_offset() == 0, "back to the PC clock");
    }

    w9xtls_ctx_free(ctx);
    w9xtls_global_cleanup();
}

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : ".";
    if (strlen(dir) > MAX_PATH - 16) dir = ".";
    sprintf(seed_path, "%s\\W9XTLS.RND", dir);
    sprintf(json_path, "%s\\DLLTEST.JSN", dir);

    printf("W9XDLLT: W9XTLS.DLL test (built against w9xtls.h %s)\n\n",
           W9XTLS_VERSION_STRING);
    part1();
    printf("\n");
    part2();
    printf("\n%d passed, %d failed\n", pass, fail);
    return fail ? 1 : 0;
}
