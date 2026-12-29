# Changelog

All notable changes to Win9XTLS. Versions follow [semantic versioning](https://semver.org/);
`W9XTLS_ABI_VERSION` tracks the binary interface of `W9XTLS.DLL` separately.

## 0.7.0 - 2026-12-29

### Added
- W9XPROXY serves several browser connections at once (up to 16), so a
  slow site or a big download no longer holds up the rest of a page. At
  most 4 upstream connections per site are open at a time (`--per-site N`,
  1-8); further requests wait for one and reuse it, so slow PCs don't run
  many full handshakes in parallel. The status page shows the current
  connections.
- `W9XPTRAY.EXE`: W9XPROXY as a tray icon instead of a console window, with
  a menu for the status page, **Start with Windows** and **Exit**.
- W9XPROXY `--log FILE`. The "browser stopped reading" note now follows
  the request it belongs to (it used to come before it).
- Tests: `thread_test` (8 threads on one context) and `make tsan-test`
  (the end-to-end tests under ThreadSanitizer; in CI too); parallel
  W9XPROXY tests.

### Changed
- The library is thread-safe: different connections may run on different
  threads at once, sharing one context. wolfSSL is no longer built
  `SINGLE_THREADED`; the entropy pool, library clock, session cache and
  keep-alive pool are locked, and `w9xtls_last_error_detail()` is per
  thread. Open Watcom builds use the multithreaded C runtime (`-mthreads`).

## 0.6.0 - 2026-12-25

About twice as fast: release binaries are now built with MinGW-w64.

### Added
- MinGW-w64 builds of `W9XTLS.DLL` and its test program
  (`make TARGET=mingw dll`) and of W9XBENCH (`make TARGET=mingw bench`).
- CI: the MinGW job builds everything, lists every DLL function each
  program imports (`scripts/list_imports.py`) and publishes a CD image for
  86Box.
- The import check notes when a program needs `MSVCRT.DLL`, which early
  Windows 95 installs lack.

### Changed
- Release binaries are built with MinGW-w64 (GCC): full handshakes take
  about half the CPU time of the Open Watcom build (Wikipedia on a Pentium
  166: 499 ms instead of 1126 ms) and bulk encryption is ~4x faster. These
  need `MSVCRT.DLL`. Releases also include the Open Watcom build
  (`-win9x-watcom.zip`), which doesn't.
- CI: the MinGW job is required for releases.
- American spelling throughout; two messages changed: "library not
  initialized", "invalid or unsynchronized time server reply".

## 0.5.0 - 2026-12-15

First public release.

### Added
- Connection reuse (HTTP keep-alive) in the fetch API: after a fetch the
  connection stays open if the server allows it, and the next fetch to the
  same host reuses it with no handshake. Up to 4 idle connections per
  context, 30 s each; `w9xtls_ctx_set_keepalive()` tunes or disables it.
- gzip in the fetch API: requests `Accept-Encoding: gzip` and decompresses
  as data arrives, checking every member's CRC-32 and length; compressed
  bodies are capped (64 MB when counting past a memory buffer) against zip
  bombs. `w9xtls_ctx_set_gzip()` turns it off; a caller's own
  `Accept-Encoding` gets the raw body. Uses miniz 3.1.2 (MIT, decompression
  only, about 17 KB in the DLL).
- Fuzz target for the gzip decoder; 22 decoder tests.
- `W9XGET -v` splits connection setup into DNS, TCP and TLS time, and TLS
  time into CPU and network wait (also per handshake with `--bench`), and
  shows how long start-up entropy gathering took.
- `W9XBENCH.EXE` (`make TARGET=watcom bench`): times the public-key
  operations a handshake can need, with the shipped wolfSSL settings.
- `tests/win9x/PHASE3.BAT`: profiling run for slow CPUs.
- CI: experimental MinGW-w64 build with the Windows 9x import check.

### Changed
- Short intervals are timed with `QueryPerformanceCounter`: `GetTickCount`
  only moves in ~55 ms steps on Windows 9x.

## 0.4.0 - 2026-12-14

Not released separately (folded into 0.5.0).

### Added
- Clock fallback for PCs with a wrong date: `w9xtls_set_clock_mode()`
  (`W9XTLS_CLOCK_AUTO` asks an SNTP server after a certificate date error
  and retries), `w9xtls_sync_clock()`, `w9xtls_clock_offset()`. The Windows
  clock is never changed; SNTP time before the library's build date is
  refused. `--auto-clock` and `--sntp SERVER` in W9XGET and W9XPROXY.
- `w9xtls_ctx_set_deadline()`: an overall time limit for each fetch,
  covering connecting, handshakes, redirects and the download.
- `w9xtls_ctx_add_local_cas()`: trust a `ROOTS.PEM` in the program's
  folder. W9XGET and W9XPROXY load it automatically.
- Fuzzing: libFuzzer/ASan/UBSan targets for the HTTP, PEM, SNTP and URL
  parsers, `make fuzz` / `make fuzz-smoke`, and a CI job.
- W9XDLLT checks the new functions on Windows 9x.

### Fixed
- The SNTP sanity check overflowed on Win32 (32-bit `long`) and refused
  every real time; found on Windows 95. CI now also runs the native tests
  as 32-bit code.
- Root certificates are loaded without checking their own dates. Before, a
  PC whose clock had reset (e.g. to 1980) silently loaded no roots, and
  every site failed as "not trusted" instead of pointing at the clock.

### Changed
- `W9XTLS_ABI_VERSION` stays 1: the new functions are additions.
- New error code `W9XTLS_ERR_TIME` (-19): the time server gave no usable
  answer (returned by `w9xtls_sync_clock()`).
- `w9xsntp_parse_reply()` split out of the SNTP query (internal).

## 0.3.1 - 2026-12-14

Preparation for publishing (not released separately).

### Fixed
- `w9xtls_global_init()` / `w9xtls_global_cleanup()` are now reference
  counted. Before, when two components of one program used the library,
  the first to clean up shut it down under the other.
- HTTP: a `Content-Length` that is not a plain number, is negative,
  overflows, or contradicts another `Content-Length` is now refused as a
  protocol error instead of being read loosely. More than 16 interim (1xx)
  responses in a row are refused.
- `scripts/fetch_wolfssl.sh` no longer changes the repository it runs in:
  in a normal clone it checks out exactly the pinned wolfSSL commit. Moving
  the pin is now explicit (`WOLFSSL_TAG=... scripts/fetch_wolfssl.sh`).
- Documentation: the error detail and all library state are per process,
  not per thread; the header now says so.

### Added
- GitHub Actions CI: native unit, TLS, proxy and C89 checks; Open Watcom
  build of the tools and `W9XTLS.DLL`; Windows 9x import and export checks.
- `CHANGELOG.md`, `SECURITY.md`; README sections on shipping a program
  that uses the library, security notes, and what the GPL means for users.

### Changed
- W9XPROXY now reports the library version (it said 0.2.0).

## 0.3.0 - 2026-12-14

### Added
- `W9XTLS.DLL`: every function is `__stdcall` and exported under its plain
  name, for C, Visual Basic 5/6 and Delphi. Open Watcom import library and
  `W9XTLS.DEF` (for other compilers) are generated from `w9xtls.h`.
- `w9xtls_fetch_mem()` / `w9xtls_fetch_file()`: GET an `https://` URL in
  one call, following up to 5 redirects (to `https://` only), with the HTTP
  status separate from errors and the full size reported when a buffer is
  too small.
- `W9XTLS_ABI_VERSION` / `w9xtls_abi_version()`; error codes -14 to -18.
- `bindings/W9XTLS.BAS` (VB5/6) and `bindings/W9XTLS.PAS` (Delphi).
- `W9XDLLT.EXE` on-target DLL test: 16/16 on Windows 95, 98 SE and ME.

### Changed
- On Windows, all public functions now use `__stdcall`. Programs linking
  the static library must be rebuilt against the new header.

## 0.2.0 - 2026-12-13

### Added
- TLS session resumption: TLS 1.3 tickets and TLS 1.2 tickets / session
  IDs, kept per context for 8 hosts. On a Pentium 166, a resumed handshake
  takes ~180 ms instead of ~1.3 s.
- `w9xtls_conn_resumed()`, `w9xtls_ctx_forget_sessions()`,
  `options.no_resumption`; `--no-resume` in W9XGET; `https-resumed` in the
  W9XPROXY log.

### Fixed
- Keep resuming with servers that send no new ticket on a resumed
  connection (Wikipedia), and accept TLS 1.2 tickets with a lifetime hint
  of 0 (Go servers).

## 0.1.0 - 2026-12-11 to 2026-12-13

### Added
- TLS 1.3 / 1.2 client library for Windows 95, 98 and ME on wolfSSL 5.9.4:
  Win9x-safe platform layer, entropy pool with seed file, 40 built-in root
  certificates, fail-closed host name and IP checks, SNTP clock check,
  HTTP/1.1 client.
- `W9XGET.EXE` test client and `W9XPROXY.EXE` HTTP-to-HTTPS upgrading
  proxy for unmodified programs (Internet Explorer 3 to 5.5).
- Windows 9x import checker; on-target test script; tested on Windows 95
  OSR2 (Pentium 166), 98 SE and ME in 86Box.
