# Design notes

## Why wolfSSL

- Written in portable ANSI C for embedded systems.
- Supports TLS 1.3 and 1.2 as a client.
- Lets the application supply the network I/O and the RNG seed, which is
  exactly where Windows 9x needs custom code.
- Someone has already ported it to 16-bit Windows 3.1 for TLS 1.3, so 32-bit
  Windows 9x is the easier case.

BearSSL was ruled out because it has no TLS 1.3. Wikimedia already requires
TLS 1.2 and is working towards 1.3, so a 1.2-only stack would have an expiry
date. Recent mbedTLS needs a C99 compiler.

The wolfSSL profile is `config/user_settings.h`. Native test builds and
Windows 9x builds use the same file, so what you test is what you ship.

## Threat model and choices

| Concern | Decision |
|---|---|
| Protocol versions | TLS 1.3 preferred, TLS 1.2 minimum; 1.0 and 1.1 compiled out |
| Ciphers | ChaCha20-Poly1305 first (fast without AES-NI), then AES-GCM |
| Key exchange | X25519 key share only (halves keygen time); P-256/P-384 accepted on HelloRetryRequest |
| Server auth | Full chain verification plus host name (SNI always sent); IP hosts checked against IP SANs |
| Failure mode | Fail closed: if a check can't be set up, the connection is refused |
| Trust store | 40 roots compiled in (about 38 KB) (see `certs/MANIFEST.md`); apps can add more |
| Session resumption | Per context, in memory only, 8 slots keyed by exact host and port (resumption skips certificate checks, so a session is only offered to the name it was verified for). TLS 1.3 tickets are replaced by the new ticket from each connection; if a resumed connection brings none (Wikipedia's servers send none), the ticket just used is kept for reuse. TLS 1.2 uses tickets or session IDs; a ticket lifetime hint of 0 ("unspecified", sent by Go servers) is taken as 2 hours. If a resumption attempt fails mid-handshake, one full handshake is tried before reporting an error. `no_resumption` turns it off |
| Revocation | Not checked (no OCSP/CRL). Same as most embedded clients; short-lived certificates limit the exposure |
| Client certificates | Not supported (client only, `NO_WOLFSSL_SERVER`) |

`insecure_no_verify` / `--insecure` exists only for lab debugging.

## Randomness (the part most likely to go wrong)

Windows 9x's CryptoAPI exists, but nobody should rely on its quality on 9x,
so `w9x_entropy.c` keeps its own pool:

```
state S (32 bytes), counter n
add(x):     S = SHA256("A" || S || n || len || x)
extract(k): out_i = SHA256("O" || S || n || i);  then S = SHA256("R" || S || n)
```

Each source gets a deliberately pessimistic credit, and seeding fails
(closed) until 256 bits have been credited:

| Source | Credit |
|---|---|
| CryptGenRandom (loaded dynamically) | 192 bits |
| Seed file `W9XTLS.RND` (64 bytes; rewritten on load and at exit) | 128 bits |
| Timer jitter (RDTSC when the CPU has it, else QueryPerformanceCounter) | 1 bit per 4 samples that pass a repeat test |
| System state (PIDs, memory, disk, cursor, time) | 16 bits |
| GUI events via `w9xtls_entropy_event()` | 1 bit per 8 distinct-timing events |

RDTSC is only used after CPUID confirms the CPU has a timestamp counter (and
CPUID itself is probed through the EFLAGS.ID bit first), so the code is safe
on a 486 and needs no OS help. Emulators can make timers very regular. The repeat
test then gives jitter no credit, rather than over-crediting a predictable
clock. Check this on 86Box and UTM: `W9XGET -v` prints the credited total.

wolfSSL's Hash-DRBG is seeded through `CUSTOM_RAND_GENERATE_SEED` →
`w9xtls_rng_seed()`. If the pool can't supply a seed, wolfSSL refuses to
create the connection instead of running on a weak one.

## Clock

Certificate validity needs the date to be roughly right. Old PCs often
aren't. The library reports `W9XTLS_ERR_CLOCK` when a certificate fails
on dates, and `w9xsntp_query()` / `W9XGET --time` measures how far off the
local clock is. SNTP is unauthenticated, so the result is only advice: show
it to the user and never use it to override certificate checks silently.
Windows 9x lets any program set the clock, so an app may offer to fix it,
but it should ask first.

## Windows 9x compatibility rules

The baseline is Windows 95 with the Winsock 2 update; Windows 98 and ME
are supersets of it.

`src/platform_win32.c` is the only file that touches Win32:

- ANSI ("A") functions only.
- Winsock 2 calls that exist on every 9x release: `gethostbyname`, `select`,
  `ioctlsocket`. No `getaddrinfo`, `inet_pton` or `WSAPoll`.
- Anything optional (CryptoAPI) is loaded
  with `GetProcAddress`, so a missing function means a fallback, not a
  loader error.

`scripts/check_win9x_imports.py` reads the import table of the built `.exe`
and fails the build on known DLLs and functions newer than Windows 9x. That includes the
MSVCRT 7+ runtime functions that modern MinGW pulls in. It catches the
common mistakes, but it is not proof: always run the binary on Windows 9x too.

## HTTP

`w9x_http.c` is deliberately small:
- Request/response over any read/write callbacks.
- Bodies by Content-Length, chunked, or read-until-close.
- No gzip, no redirects followed automatically (`location` is reported),
  no proxies.

A higher-level fetch layer (redirects, gzip via zlib, connection reuse) is on
the roadmap.

## Code style

- C89 with declarations at the top of blocks, `/* */` comments and no
  `long long` in Win9XTLS's own code, so it compiles with Open Watcom, MinGW
  and VC6-era compilers.
- `make c89check` enforces this for the portable files.

## W9XTLS.DLL

- **Calling convention:** every public function is `__stdcall` on Windows
  (static library and DLL alike), the convention Visual Basic's `Declare`
  and the Win32 API use. Exports carry plain names (`w9xtls_connect`); the
  Open Watcom import library maps the decorated C symbols
  (`_w9xtls_connect@16`) to them. Both lists are generated from
  `w9xtls.h` by `scripts/dll_exports.py`, and the build checks the DLL's
  export table against the header.
- **Binary interface:** every parameter is 4 bytes, and `w9xtls_options`
  is eight 4-byte fields, so VB Types and Delphi packed records match it
  without padding rules. `W9XTLS_ABI_VERSION` changes only if an existing
  function or the options layout changes; new things arrive as new
  functions.
- **Memory:** the DLL never hands out memory for the caller to free (it has
  its own C runtime heap). Strings it returns are static.
- **Threads:** connections may run on different threads at once. wolfSSL
  locks its shared state with CRITICAL_SECTIONs (POSIX: pthread mutexes);
  no atomic instructions API is used, since Windows 95 lacks
  `InterlockedCompareExchange`. Win9XTLS locks the entropy pool and library
  clock (one global lock) and each context's session and keep-alive caches
  (one lock per context); the error detail is kept per thread (TlsAlloc).
  `make tsan-test` runs the end-to-end tests under ThreadSanitizer, including
  eight threads sharing one context and W9XPROXY's parallel connections.
- **Fetch API:** one connection per call with `Connection: close`;
  session resumption keeps repeat calls cheap. Redirects are followed only
  to `https://` (a redirect to `http://` is an error, never a silent
  downgrade), at most 5.

## Time

- **Library clock:** certificate dates are checked against the PC clock
  plus an offset (wolfSSL's `wc_SetTimeCb`). The offset is 0 unless the
  program calls `w9xtls_sync_clock()` or sets `W9XTLS_CLOCK_AUTO`, in which
  case a certificate date error triggers one SNTP query (at most every 10
  minutes) and a retry if the PC clock is off by more than 5 minutes. The
  Windows clock is never changed.
- **Rollback floor:** SNTP time earlier than the date the built-in root
  store was generated is refused, as is time more than 40 years later, so
  spoofed time can't revive certificates that expired before the build.
- **Trust anchors are loaded without date checks** (RFC 5280 6.1). With the
  check, a PC whose clock reset to 1980 loaded no roots at all and reported
  every site as untrusted instead of pointing at the clock.
- **Deadlines:** `w9xtls_ctx_set_deadline()` turns into an absolute tick
  value per fetch; every socket wait (connect, handshake, reads, writes,
  redirects) is cut short to the time left. DNS lookups can't be bounded on
  Windows 9x (`gethostbyname` blocks).
- **Known limit:** times are `long` (32-bit on Win32), so the year 2038
  problem applies; well beyond the useful life of these machines, but
  noted.

## Fetch API: keep-alive and gzip

- **Keep-alive:** each context keeps up to 4 idle connections (30 s). A
  fetch takes one for the same host:port if it is still open
  (`w9xtls_conn_alive`); if the server closed it just as it was reused and
  nothing came back, the GET is repeated once on a new connection. A
  connection is parked only after a complete response that allows reuse;
  aborted or failed transfers close it.
- **gzip:** `src/w9x_gunzip.c` is a byte-at-a-time state machine for the
  RFC 1952 header (so it can be split anywhere) around miniz's raw inflate,
  with CRC-32 and ISIZE checks per member and concatenated members. The
  decompressed size is capped (64 MB when only counting past a memory
  buffer, 2 GB for files) so a small response can't expand without bound.
  A compressed `Content-Length` is not used as the body size.

