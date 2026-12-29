# Win9XTLS

<img src="docs/images/cryptui-4103-2x.png" align="right" width="240" height="452"
     alt="A Windows 9x computer connected by a dotted line, through a padlock and keys, to a web page">

Modern HTTPS (TLS 1.3 and 1.2) for Windows 95/98/ME, as a small C library
any retro project can link against. It runs entirely on the vintage machine,
with no proxy or gateway.

It wraps [wolfSSL](https://github.com/wolfSSL/wolfssl) with everything
Windows 9x is missing:

- **A Win9x-safe platform layer**: Winsock, ANSI APIs only, nothing newer than 1999.
- **An entropy pool**, because Win9x has no trustworthy random source.
- **Its own root certificates**, because Win9x's store is decades out of date.
- **A clock check**, because certificates fail when the CMOS clock is wrong.
- **A tiny HTTP/1.1 client and a test tool**, `W9XGET.EXE`.

<br clear="right">

## Supported systems

| System | Expected | Notes |
|---|---|---|
| Windows 98 / 98 SE | yes | primary test target |
| Windows ME | yes | same Windows 9x core and system DLLs as 98 |
| Windows 95 (OSR2 or later recommended) | yes, with the **Winsock 2 update** | stock Windows 95 has only Winsock 1.1; install Microsoft's free "Windows Sockets 2 for Windows 95" update first. CryptoAPI arrives with IE 3.02+ or OSR2; without it the entropy pool uses its other sources. The standard download also needs `MSVCRT.DLL`, which most Windows 95 systems have; if not, use the Watcom download (see below) |
| Windows NT 4.0 / 2000 / XP | probably | same Win32 API; not a goal, but nothing NT-only is used |

CPU: a 486 or newer works. A Pentium or later is strongly recommended, for
speed and for the RDTSC timer used in entropy gathering.

## Quick start (on a Mac or Linux)

wolfSSL is a git submodule, so clone with `--recursive`:

```sh
git clone --recursive https://github.com/jpshugrue/Win9XTLS.git Win9XTLS
cd Win9XTLS
make test                         # unit tests (no network needed)
make                              # native build: build/posix/w9xget
make tls-test                     # end-to-end TLS tests on localhost
make proxy-test                   # end-to-end W9XPROXY tests on localhost
build/posix/w9xget -v https://en.wikipedia.org/w/rest.php/v1/page/Earth/bare
```

If you cloned without `--recursive`, or used GitHub's "Download ZIP" (which
leaves submodules out), run `scripts/fetch_wolfssl.sh`: it fetches exactly
the wolfSSL version this repository pins.

Ready-built Windows 9x binaries are attached to each
[release](https://github.com/jpshugrue/Win9XTLS/releases), in two builds of
the same code:

- `win9xtls-<version>-win9x.zip`: built with MinGW-w64 (GCC). Use this one:
  its handshakes take about half the CPU time. It needs `MSVCRT.DLL`, which
  Windows 98 and ME include and most Windows 95 systems have (it came with
  later Windows 95 releases and with programs such as Internet Explorer 4).
- `win9xtls-<version>-win9x-watcom.zip`: built with Open Watcom, which links
  its C runtime in, so it runs without `MSVCRT.DLL`. Use it if the programs
  above report that `MSVCRT.DLL` is missing.

Needs: a C compiler, GNU make, Python 3 and OpenSSL (for the local test
servers); Go is optional (one extra TLS test server).

## Building for Windows 9x

```sh
make TARGET=mingw                 # MinGW-w64 -> build/mingw/w9xget.exe
make TARGET=mingw check-imports   # check the .exe imports only Win9x APIs
make TARGET=mingw dll             # W9XTLS.DLL and its test program
make TARGET=mingw iso             # CD image to mount in 86Box / UTM
```

`TARGET=watcom` builds the same things with Open Watcom v2. Both are tested
on Windows 95, 98 SE and ME. MinGW-w64 (`i686-w64-mingw32-gcc`, Homebrew's
`mingw-w64` package) is the release build because GCC's code runs the
handshake math about twice as fast; the Watcom build doesn't need
`MSVCRT.DLL`. See [docs/WIN9X_TESTING.md](docs/WIN9X_TESTING.md) for
installing the toolchains on macOS and the emulator workflow.

On Windows 9x:

```
W9XGET --time                           check the clock (SNTP)
W9XGET -v https://en.wikipedia.org/     fetch a page
W9XGET --bench 5 https://www.google.com/  time 5 handshakes (2nd onward
                                        are resumed; add --no-resume to
                                        time full handshakes only)
W9XGET --list-cas                       list the built-in roots
W9XGET --auto-clock https://...         if the PC's date is wrong, use
                                        internet time for the check
```

A `ROOTS.PEM` file next to `W9XGET.EXE` or `W9XPROXY.EXE` adds trusted
roots without a rebuild.

## W9XPROXY: modern HTTPS for programs you can't recompile

`W9XPROXY.EXE` runs on the Windows 9x machine and lets **existing** programs
(Internet Explorer, Netscape, download managers, anything with an HTTP
proxy setting) reach today's HTTPS-only sites:

```
W9XPROXY                      (leave the window open; -q for quiet)
```

Or run **`W9XPTRAY.EXE`**, the same proxy without a window: a padlock icon
next to the clock. Double-click it for the status page; right-click for
**Start with Windows** and **Exit**. It takes the same options (logging
only with `--log FILE`).

Then in Internet Explorer: **Tools → Internet Options → Connections → LAN
Settings → Use a proxy server**, address `127.0.0.1`, port `8080`. Type
addresses with **`http://`**.

- **`http://site/` is fetched as `https://site/`** over TLS 1.3/1.2 with full
  certificate checks. Links, redirects and `Secure` cookie flags in the
  response are rewritten, so the browser stays on the proxy.
- **Explicit ports, IP addresses and dotless intranet names** pass through
  as plain HTTP.
- **A bad certificate shows an error page.** It never silently downgrades
  to plain HTTP. Sites with no HTTPS at all (port 443 closed) fall back to
  plain HTTP unless you pass `--no-fallback`.
- **Several browser connections are served at once** (up to 16), so a slow
  site or a big download doesn't hold up the rest of the page. To keep slow
  PCs quick, at most 4 connections per site are open at a time
  (`--per-site N` changes that); further requests wait for one of them and
  reuse it.
- **Connections are reused** (up to 8 idle), so a page with many images
  costs one handshake rather than one per image.
- **New connections to a site already visited resume the TLS session**
  (`https-resumed` in the log), skipping the key exchange and the
  certificate-chain check, the slow part on a Pentium.
- **`http://w9xproxy/`** shows a status page.
- **Wrong PC date?** `W9XPROXY --auto-clock` uses internet time for
  certificate checks when the PC's clock is off (shown on the status page).
- **Some sites block 1990s browsers by their User-Agent** (they answer 403).
  `W9XPROXY --user-agent "Mozilla/5.0 ..."` sends a modern one instead.

Limits:
- **Typing `https://` won't work.** The browser then makes its own outdated
  TLS connection (a `CONNECT` request), and the proxy answers with a page
  explaining to use `http://` instead.
- **Fixing the encryption doesn't make modern pages render.** Many sites
  need JavaScript and CSS that 1999-era browsers lack, so expect simple and
  text-oriented sites to work best.
- **Sites behind strict bot protection may refuse it.** Akamai-protected
  sites (for example text.npr.org and lite.cnn.com) answer "Access Denied"
  even with a modern User-Agent, because they recognize the TLS handshake
  itself as a non-browser client. Imitating a browser's handshake is
  deliberately out of scope.

## Layout

```
include/w9xtls.h        public API (C89, C++-safe)
src/w9xtls.c            TLS wrapper over wolfSSL
src/platform_win32.c    Windows 9x platform layer (sockets, clocks, entropy)
src/platform_posix.c    macOS/Linux platform layer (for testing)
src/w9x_entropy.c       entropy pool that seeds wolfSSL's DRBG
src/w9x_http.c          HTTP/1.1 client over any stream
src/w9x_fetch.c         one-call HTTPS GET (w9xtls_fetch_mem / _file)
src/w9x_sntp.c          SNTP clock check
src/ca_bundle_data.c    built-in roots (generated from certs/roots/)
config/user_settings.h  wolfSSL build profile (TLS 1.3/1.2 client only)
tools/w9xget.c          command-line client and test harness
tools/w9xproxy.c        HTTP-to-HTTPS upgrading proxy (W9XPROXY.EXE)
bindings/               Visual Basic 5/6 (W9XTLS.BAS) and Delphi (W9XTLS.PAS)
scripts/                CA bundle, Win9x import checker, ISO, wolfSSL fetch
tests/                  unit, SNTP, import checker, CA and TLS tests
docs/                   design, Windows 9x testing workflow, roadmap
```

## Using it from your own project

Two ways in:

- **W9XTLS.DLL** (`make TARGET=mingw dll` or `TARGET=watcom`, output in
  `build/<target>/dll/`):
  one file to ship next to your .exe. Its functions use `__stdcall` and
  are exported under their plain names, so any Win32 language can call it:
  - **C/C++**: include `w9xtls.h` and link `libw9xtls_dll.a` (MinGW) or
    `w9xtls_dll.lib` (Open Watcom). For other compilers, make an import
    library from `W9XTLS.DEF` (`lib /def:W9XTLS.DEF /machine:x86` for MSVC).
  - **Visual Basic 5/6**: add `bindings/W9XTLS.BAS` to the project.
  - **Delphi**: add `bindings/W9XTLS.PAS` to the uses clause.
- **Static library**: link `build/<target>/w9xtls.lib` (Watcom) or
  `libw9xtls.a`, add `include/` to your include path, and link `ws2_32`,
  `advapi32`, `user32` and `kernel32`.

For simple downloads you don't need the connection functions at all:

```c
w9xtls_global_init("W9XTLS.RND");
ctx = w9xtls_ctx_new(NULL);
rc = w9xtls_fetch_mem(ctx, "https://en.wikipedia.org/api/rest_v1/page/summary/Encarta",
                      "User-Agent: MyApp/1.0 (me@example.com)\r\n",
                      buf, sizeof buf, &len, &status);   /* or w9xtls_fetch_file */
```

It follows redirects (only to other `https://` addresses), returns the HTTP
status separately from network errors, and tells you the full size if the
buffer was too small. It asks for gzip and decompresses it as it arrives
(often 3–10 times less to download), and reuses the open connection for the
next fetch to the same site, so repeat calls skip the handshake entirely.
`w9xtls_ctx_set_gzip()` and `w9xtls_ctx_set_keepalive()` turn these off.

### Shipping a program that uses it

- **Put `W9XTLS.DLL` in your program's own folder**, not in
  `C:\WINDOWS\SYSTEM`, so programs built against different versions never
  replace each other's copy. At startup, check that `w9xtls_abi_version()`
  equals `W9XTLS_ABI_VERSION`; it changes only if an existing function
  changes incompatibly.
- **Seed file:** pass a path in a writable folder to
  `w9xtls_global_init()`. Never ship a seed file with your program: every
  copy would start from the same random state. (The library refuses to
  start without enough entropy, so a missing file is fine.)
- **Threads:** different connections may be used from different threads at
  once, sharing one context (its session cache and keep-alive pool are
  locked). Use each connection from one thread at a time, call
  `w9xtls_global_init`/`cleanup` from one thread, and finish setting up a
  context (adding CAs, options) before other threads use it.
- **Init and cleanup are counted**, so an add-in and its host (or two
  libraries) can each call `w9xtls_global_init()` / `w9xtls_global_cleanup()`.
- **The clock matters.** Certificate checks fail if the PC's date is wrong,
  common on old machines with flat CMOS batteries. `W9XTLS_ERR_CLOCK` tells
  you when that's the likely cause. `w9xtls_set_clock_mode(W9XTLS_CLOCK_AUTO,
  NULL)` makes the library ask an internet time server (SNTP) after such an
  error and retry with the corrected time; it never changes the Windows
  clock. See the security note below.
- **Time limits.** `timeout_ms` limits each network operation;
  `w9xtls_ctx_set_deadline()` limits each whole fetch, so a server that
  drips data slowly can't hold your program up.
- **Let users add roots.** `w9xtls_ctx_add_local_cas()` trusts a `ROOTS.PEM`
  in your program's folder, so users can add or (with `no_builtin_cas`)
  replace roots without a new build.
- **Visual Basic and Delphi:** the declarations in `bindings/` are checked
  against the header by the test suite, but have not yet been compiled in
  real VB5/VB6 or Delphi projects. Reports welcome.

## Security notes

- Certificates are verified against the built-in roots (or yours), with
  host name checking; failures never fall back to an unverified connection.
  `insecure_no_verify` exists for lab debugging only.
- **No revocation checking** (no OCSP or CRL), like most embedded clients.
- **The root store ages.** The built-in roots are a snapshot of Mozilla's
  store (see `certs/MANIFEST.md`); update to new releases, or add roots with
  `ROOTS.PEM` or `w9xtls_ctx_add_ca_file()`.
- **Internet time isn't authenticated.** With the clock fallback on, someone
  who can tamper with your traffic could feed a wrong time. The library
  refuses any time earlier than its own build date, so that can't revive
  long-expired certificates; it's off unless a program turns it on.
- **The parsers are fuzzed** (HTTP, PEM, SNTP, URLs, gzip) in CI with libFuzzer
  and AddressSanitizer: `make fuzz-smoke`, or `make fuzz` with clang.
- **Randomness** comes from a conservative entropy pool (see
  `docs/DESIGN.md`); it is the part most worth reviewing.
- To report a vulnerability, see [SECURITY.md](SECURITY.md).

- **Ship a seed file path** (for example `W9XTLS.RND` next to your .exe).
- **GUI applications**: forward window messages to `w9xtls_entropy_event()`.
  User input is the best entropy source on a 1998 PC.
- **APIs with a User-Agent policy** (Wikimedia's, for example): send your own
  `User-Agent:` header, including contact details.

## License

GPL-3.0-or-later, the same as the open-source wolfSSL release it links with.
See `LICENSE`.

Third-party code: wolfSSL (GPL-3.0, `third_party/wolfssl`, a submodule) and
the decompression part of miniz 3.1.2 (MIT, `third_party/miniz`, see its
`README.md`). Programs that ship `W9XTLS.DLL` should include both licenses.

What that means for you: a program that uses Win9XTLS (linked statically
or through `W9XTLS.DLL`) is a combined work with wolfSSL and must also be
distributed under GPL-3.0-compatible terms, with its source available.
Hobby and open-source projects are fine. For a closed-source program,
wolfSSL offers commercial licenses; contact wolfSSL Inc. This is a summary,
not legal advice.

Changes are listed in [CHANGELOG.md](CHANGELOG.md).
