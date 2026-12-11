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
- [ ] Open Watcom build runs on 86Box (Pentium-class) and UTM
- [ ] Run on Windows 95 OSR2 + Winsock 2 update, Windows 98 SE and Windows ME
- [ ] Real-world hosts: Wikipedia, Google, Let's Encrypt, Cloudflare-fronted sites
- [ ] badssl.com negative tests behave on Win9x
- [ ] Record handshake timings; tune `WOLFSSL_SP_*` / cipher order if needed
- [ ] Entropy behaviour under each emulator (jitter credit, CryptoAPI presence)
- [ ] MinGW build checked with `check-imports` and run on Win9x

## 0.3: nicer for applications
- [ ] TLS session resumption (tickets) to skip full handshakes on reconnect
- [ ] Connection reuse (HTTP keep-alive) helper
- [ ] Redirect following and gzip decoding (zlib) in a `w9xfetch` layer
- [ ] Optional non-blocking API for GUI apps (message-loop friendly)
- [ ] DLL build (`W9XTLS.DLL`) with a stable C ABI for VB5/VB6/Delphi users
- [ ] Loading extra roots from a `ROOTS.PEM` next to the .exe

## Later
- [ ] Local HTTPS→HTTP loopback proxy (`W9XPROXY.EXE`) so IE5 and other
      period apps can reach modern sites through `http://127.0.0.1`
- [ ] NT4 / 2000 verification
- [ ] Optional OCSP stapling check
- [ ] Root store update mechanism (signed bundle)
