# Win98TLS

Modern HTTPS (TLS 1.3 and 1.2) for Windows 95/98/ME, as a small C library
any retro project can link against. It runs entirely on the vintage machine,
with no proxy or gateway.

It wraps [wolfSSL](https://github.com/wolfSSL/wolfssl) with everything
Windows 98 is missing:

- **A Win98-safe platform layer**: Winsock, ANSI APIs only, nothing newer than 1999.
- **An entropy pool**, because Win98 has no trustworthy random source.
- **Its own root certificates**, because Win98's store is decades out of date.
- **A clock check**, because certificates fail when the CMOS clock is wrong.
- **A tiny HTTP/1.1 client and a test tool**, `W98GET.EXE`.

```c
#include "w98tls.h"

w98tls_global_init("W98TLS.RND");
w98tls_ctx  *ctx  = w98tls_ctx_new(NULL);          /* built-in roots */
w98tls_conn *conn = w98tls_connect(ctx, "en.wikipedia.org", 443, &err);
w98tls_write_all(conn, request, len);
while ((n = w98tls_read(conn, buf, sizeof buf)) > 0) { ... }
w98tls_close(conn);
w98tls_ctx_free(ctx);
w98tls_global_cleanup();
```

## Status

Version 0.1. The core works and is tested natively, and it cross-compiles to
a Win32 `.exe`. It hasn't been run on Windows 98 yet.

| What | State |
|---|---|
| Native build (macOS/Linux, x86-64 and ARM64) against wolfSSL 5.9.4 | builds without warnings |
| Unit tests: SHA-256, entropy, PEM, HTTP parser, URLs, SNTP, CA bundle | passing |
| End-to-end TLS tests against local OpenSSL / Python servers | 19/19 passing |
| Open Watcom v2 cross-build → `W98GET.EXE` (~760 KB) | builds |
| Import check: 70 functions from KERNEL32/USER32/WS2_32, all Win95-era | passing |
| Running on Windows 98 (86Box / UTM / real hardware) | **next step** |

The local TLS tests cover:
- TLS 1.3 and TLS 1.2, with ECDSA and RSA-PSS server keys.
- Chain verification and hostname verification, including IP-address hosts.
- Rejection of untrusted CAs.
- Detecting expired certificates and reporting a clock hint.
- Version negotiation and refusal when versions don't match.
- HEAD requests, chunked responses, and a byte-exact 1 MiB download.

## Quick start (on a Mac or Linux)

```sh
git clone <this repo> Win98TLS && cd Win98TLS
scripts/fetch_wolfssl.sh          # adds wolfSSL v5.9.4-stable as a submodule
make test                         # unit tests (no network needed)
make                              # native build: build/posix/w98get
make tls-test                     # end-to-end TLS tests on localhost
build/posix/w98get -v https://en.wikipedia.org/w/rest.php/v1/page/Earth/bare
```

## Building for Windows 98

```sh
make TARGET=watcom                # Open Watcom v2 -> build/watcom/w98get.exe
make TARGET=watcom check-imports  # check the .exe imports only Win98 APIs
make TARGET=watcom iso            # CD image to mount in 86Box / UTM
```

`make TARGET=mingw` works too, with `i686-w64-mingw32-gcc` (Homebrew's
`mingw-w64` package). Open Watcom is the main toolchain because its runtime
is known to work on Windows 9x. See [docs/WIN98_TESTING.md](docs/WIN98_TESTING.md)
for installing the toolchain on macOS and the emulator workflow.

On Windows 98:

```
W98GET --time                           check the clock (SNTP)
W98GET -v https://en.wikipedia.org/     fetch a page
W98GET --bench 5 https://www.google.com/  time 5 handshakes
W98GET --list-cas                       list the built-in roots
```

## Layout

```
include/w98tls.h        public API (C89, C++-safe)
src/w98tls.c            TLS wrapper over wolfSSL
src/platform_win32.c    Windows 9x platform layer (sockets, clocks, entropy)
src/platform_posix.c    macOS/Linux platform layer (for testing)
src/w98_entropy.c       entropy pool that seeds wolfSSL's DRBG
src/w98_http.c          HTTP/1.1 client over any stream
src/w98_sntp.c          SNTP clock check
src/ca_bundle_data.c    built-in roots (generated from certs/roots/)
config/user_settings.h  wolfSSL build profile (TLS 1.3/1.2 client only)
tools/w98get.c          command-line client and test harness
scripts/                CA bundle, Win98 import checker, ISO, wolfSSL fetch
tests/                  unit, SNTP, import checker, CA and TLS tests
docs/                   design, Windows 98 testing workflow, roadmap
```

## Using it from your own project

Link `build/<target>/w98tls.lib` (Watcom) or `libw98tls.a`, add `include/`
to your include path, and link `ws2_32`, `advapi32`, `user32` and `kernel32`.

- **Ship a seed file path** (for example `W98TLS.RND` next to your .exe).
- **GUI applications**: forward window messages to `w98tls_entropy_event()`.
  User input is the best entropy source on a 1998 PC.
- **APIs with a User-Agent policy** (Wikimedia's, for example): send your own
  `User-Agent:` header, including contact details.

## Licence

GPL-3.0-or-later, the same as the open-source wolfSSL release it links with.
See `LICENSE`. wolfSSL also offers commercial licences if you need different
terms.
