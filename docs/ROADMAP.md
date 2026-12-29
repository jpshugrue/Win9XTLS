# Roadmap

## 0.1: foundation (this release)
- [x] wolfSSL 5.9.4 profile: TLS 1.3 + 1.2 client, ChaCha20 first, X25519
- [x] Platform layer for Windows 9x (Winsock 2, ANSI, dynamic optional APIs)
- [x] Entropy pool with conservative crediting and a persistent seed file
- [x] Built-in roots (23) with select/generate/check tooling
- [x] Fail-closed host name and IP verification
- [x] HTTP/1.1 client, SNTP clock check, `W9XGET` tool
- [x] Unit and end-to-end tests natively; Win9x import checker
- [x] Open Watcom v2 cross-build of `W9XGET.EXE`; imports are all Win95-era

## 0.2: proven on Windows 9x
- [x] Open Watcom build runs on Windows 98 SE in 86Box (first run 2026-12-11:
      TLS 1.3 + ChaCha20, handshakes 355–880 ms, avg 506 ms over 5)
- [x] Windows ME (4.90.3000): 10/10, TLS 1.3 handshakes avg 490 ms
- [x] Windows 95 OSR2 (4.00.1111) + Winsock 2 update, Pentium (P54C) 166 MHz:
      10/10 on a cold start (no seed file; 592 bits entropy) and warm;
      TLS 1.3 handshakes avg ~1.28 s (Google ~0.7 s, Wikipedia ~1.35 s)
- [x] Real-world hosts: Wikipedia (TLS 1.3 and 1.2), Google, Let's Encrypt
      (first run failed on a long response header; fixed and confirmed on
      Windows 98 SE in the second run: 10/10 tests passing)
- [x] Cloudflare-fronted sites (P166, Windows 95, 2026-12-15): www.cloudflare.com,
      developers.cloudflare.com, one.one.one.one and https://1.1.1.1/ (a
      certificate for an IP address) all work; full handshakes ~0.6-0.8 s
- [x] badssl.com negative tests behave on Win9x (expired, wrong host, untrusted)
- [x] Profiled on the Pentium 166 (Windows 95, `PHASE3.BAT`, 2026-12-15).
      Full handshakes are ~97% CPU: network wait is only ~30-40 ms. Costs per
      operation: X25519 123 ms, ECDSA P-256 check 73 ms, P-384 251 ms,
      RSA-2048 42 ms, RSA-4096 191 ms. Handshake CPU time per site: Google
      400 ms, Cloudflare 485, Microsoft 575, one.one.one.one 660, GitHub
      740, Wikipedia and letsencrypt.org 1120 (Let's Encrypt ECDSA chains,
      i.e. P-384 checks). `WOLFSSL_SP_4096` gave nothing (RSA-4096 196 vs
      191 ms), so it stays off. Session resumption and keep-alive remain
      the big wins (~180 ms resumed, ~35 ms reused).
- [ ] Possible: skip re-checking the signature on an intermediate
      certificate that is byte-for-byte one already verified in this
      process (wolfSSL caches chain CAs but still re-verifies them: repeat
      handshakes to Wikipedia cost the same as the first). Could save
      ~250 ms per Let's Encrypt ECDSA handshake; needs a careful design
- [x] TLS session resumption (TLS 1.3 tickets, TLS 1.2 tickets / session
      IDs), so W9XPROXY and apps skip repeat handshakes; native tests pass
- [x] Measured on the Pentium 166 against Wikipedia: full handshakes avg
      1263 ms, resumed 180 ms (7x faster). Only every other handshake
      resumed, because Wikipedia sends no new ticket on a resumed
      connection; fixed by keeping the used ticket in that case (and TLS 1.2
      tickets with a 0 lifetime hint, from Go servers, now work too)
- [x] Confirmed on the P166: `W9XGET --bench 5` resumed handshakes 2-5
      (avg 180 ms vs 1552 ms full); W9XPROXY logs `https-resumed` after its
      idle connections expire (en.wikipedia.org connect 216 ms vs 1541 ms)
- [x] Entropy behavior on 86Box / Windows 95 (2026-12-15). Pentium 166:
      cold start (no seed file) 591 bits in 466 ms, warm 57 ms. Cyrix 6x86
      (no timestamp counter, so timer jitter comes from the performance
      counter): cold start 577 bits in 200 ms, warm 512-527 bits in
      105-451 ms; RUNTESTS 10/10 and W9XDLLT 22/22 on it. Handshakes there
      take ~1.35x the Pentium 166's CPU time (Wikipedia 1.52-1.58 s)
- [x] MinGW build checked with `check-imports` (CI, MinGW-w64 13 / GCC 13.2,
      2026-12-16): W9XGET and W9XPROXY build and use only functions Windows
      9x has. Leftover: wolfSSL's headers warn about an implicit `vsnprintf`
      declaration under MinGW (harmless, to tidy up)
- [x] MinGW build run on Windows 95 (P166, 2026-12-15): W9XGET fetches
      Wikipedia over TLS 1.3. Surprise: its handshake needs 498 ms of CPU
      against 1126 ms for the Open Watcom build (686 ms vs 1428 ms in all),
      so GCC's code is ~2.3x faster for the big-number math
- [x] Full MinGW-w64 build tested (2026-12-25): RUNTESTS 10/10 and W9XDLLT
      22/22 on Windows 95 (OSR2, 4.00.1111), 98 SE and ME, so the MinGW
      W9XTLS.DLL loads by plain name and through its import library. On
      the Pentium 166 against the Watcom build: handshake CPU time
      Wikipedia 1126 -> 499 ms, Google 400 -> 184, GitHub 743 -> 330;
      resumed handshakes ~96 ms; X25519 123 -> 40 ms, P-256 73 -> 36,
      P-384 251 -> 113, RSA-2048 42 -> 20, RSA-4096 191 -> 86;
      ChaCha20-Poly1305 850 -> 3584 KB/s. `WOLFSSL_SP_4096` still gains
      nothing. The MinGW programs need MSVCRT.DLL (present on OSR2, 98, ME)
- [x] Decided (2026-12-25): MinGW-w64 is the release build from 0.6; the
      Open Watcom build ships alongside as `-win9x-watcom.zip` for Windows
      95 without MSVCRT.DLL
      Needs RUNTESTS, W9XBENCH and the proxy tests on the MinGW build, a
      MinGW build of W9XTLS.DLL (exports, `__stdcall` names, VB/Delphi
      loading) and a look at its MSVCRT.DLL use on a clean Windows 95

## 0.3: W9XPROXY
- [x] HTTP-to-HTTPS upgrading proxy for unmodified programs: link, redirect
      and cookie rewriting; connection pool; error and status pages;
      plain-HTTP fallback only when a site has no HTTPS at all
- [x] 33 native end-to-end tests; Win32 build passes the import check
- [x] Run in Internet Explorer 5 on Windows 98 SE: Wikipedia articles with
      styles and images, msn.com; connection reuse working
- [x] Downloads were capped at ~30 KB/s by Windows 9x's ~8 KB default TCP
      receive window; requesting a 64 KB buffer raised this to 200–1170 KB/s
- [x] example.com (previously "not trusted") loads after adding 17 roots;
      a 1.7 MB file transfers at ~470 KB/s, reused connections ~1170 KB/s
- [x] Akamai bot protection (text.npr.org, lite.cnn.com) refuses the TLS
      fingerprint even with IE's headers and a modern User-Agent: documented
      as a limitation
- [x] Internet Explorer 5.5 on Windows ME: Wikipedia, example.com, msn.com
      files all fetched (large files ~1.1-1.2 MB/s), connections reused;
      certificate errors shown correctly. msn.com renders blank because its
      JavaScript is too modern for IE 5.5 (not a proxy fault)
- [x] Error pages padded past 1 KB: IE replaced the short 501 "use http://"
      page with its own "friendly" error page. Confirmed on ME; padding is
      now blank lines (an HTML comment showed as text when the page arrived
      cut short), and the proxy closes browser connections gracefully.
      Re-tested on ME: the 501 page now arrives complete (its title shows,
      no stray text), and expired.badssl.com reports an expired certificate
- [x] Internet Explorer 3 on Windows 95 OSR2, Pentium 166: ~120 requests
      (several Wikipedia pages with styles and images), connections reused,
      certificate page correct. IE 3 sends https:// directly unless its
      separate "Secure" proxy field is also set
- [x] IE 3 hangs up after ~16 KB of images it cannot display (PNG, SVG),
      which threw away the TLS connection (1.3 s handshake each time): the
      proxy now finishes downloads up to 512 KB so the connection is reused
- [x] IE 3 requests "/wiki/\"" on every Wikipedia page (1.3 MB article):
      URLs containing a raw quote are now rejected immediately
- [x] System-tray mode: W9XPTRAY.EXE (same proxy, a padlock icon, menu with
      status page, Start with Windows, Exit) (0.7). 98 SE: icon, tooltip,
      status page, Start with Windows across a restart, Exit all work
- [x] Concurrency for parallel browser connections: the library is now
      thread-safe (wolfSSL locks, per-context and global locks, per-thread
      error text); W9XPROXY serves up to 16 browser connections at once
      with at most 4 upstream connections per site (0.7). 98 SE + IE: works
      (Wikipedia Earth, ~140 requests, no errors); with 2 per site, slowly
      read images held the connections and others waited up to 13 s; with
      4, mostly under 1 s (worst 6 s). RUNTESTS 10/10 and W9XDLLT 22/22 on
      95, 98 SE and ME with the thread-safe library
- [ ] Optional HTML simplification for modern pages (strip scripts, etc.)

## 0.4: nicer for applications
- [x] Connection reuse (HTTP keep-alive) in the fetch API
- [x] One-call fetch (`w9xtls_fetch_mem` / `w9xtls_fetch_file`) with safe
      redirect following (https only, at most 5)
- [x] gzip decoding for the fetch API (miniz 3.1.2, decompression only)
      Confirmed with keep-alive on Windows 95 (P166), `W9XDLLT` 22/22: a
      reused connection fetched Wikipedia in 35 ms (full handshake 1387 ms,
      resumed ~230 ms); a 314,668-byte article was identical with and
      without gzip
- [x] Clock fallback: use SNTP time for certificate checks when the PC's
      clock is wrong (flat CMOS batteries are common on old hardware)
      Confirmed on Windows 95 (P166): with the date set to 2015, `W9XGET
      --auto-clock` corrected by +347,155,221 s (~11 years) and fetched
      Wikipedia; `W9XDLLT` 21/21 (deadline, ROOTS.PEM, SNTP sync)
- [x] Overall deadline for a fetch, not just a per-read timeout
- [x] Fuzz the HTTP, PEM, SNTP and URL parsers in CI
- [ ] Optional upstream HTTP proxy support (CONNECT) for networks that need it
- [ ] Optional non-blocking API for GUI apps (message-loop friendly)
- [x] DLL build (`W9XTLS.DLL`): `__stdcall`, plain export names, import
      library and `W9XTLS.DEF`, VB5/6 and Delphi declarations, export and
      binding consistency tests
- [x] `W9XDLLT.EXE` on Windows 95 OSR2 (P166): all 28 exports found by
      name, stdcall calls correct, fetches work (Wikipedia summary 1609 ms
      full, 231 ms resumed). Its one failure was the test's own 64 KB
      buffer being too small for www.wikipedia.org (fixed); 16/16 since
- [x] `W9XDLLT.EXE` on Windows 98 SE: 16/16 (summary 628 ms full, 173 ms
      resumed); full `RUNTESTS.BAT` 11/11 on both 95 and 98 SE
- [x] `W9XDLLT.EXE` on Windows ME: 16/16 (summary 585 ms full, 155 ms
      resumed); full `RUNTESTS.BAT` 11/11
- [ ] 98 SE in 86Box freezes completely when any of our console programs
      is started by double-clicking it in Explorer (W9XGET, W9XPROXY; 0.5
      Watcom and 0.6/0.7 MinGW builds alike). Typed at an MS-DOS Prompt they
      run fine, and W9XPTRAY (a Windows program) is fine. To check: does a
      Windows console program such as PING.EXE freeze the same way?
- [ ] Windows 98 SE in 86Box froze completely when `RUNTESTS.BAT` ran from
      the CD image, but runs fine from `C:\W9XTLS`. Cause not found
      (suspect the emulated CD drive); copy files to the hard disk first
- [ ] Try the VB and Delphi declarations in real VB5/VB6/Delphi projects
- [x] Loading extra roots from a `ROOTS.PEM` next to the .exe

## Later
- [ ] NT4 / 2000 verification
- [ ] Optional OCSP stapling check
- [ ] Root store update mechanism (signed bundle)
