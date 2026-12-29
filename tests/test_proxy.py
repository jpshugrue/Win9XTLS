#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""End-to-end tests for W9XPROXY, run natively on macOS/Linux.

Plays the part of an old browser (HTTP/1.0 requests with absolute URLs, as
IE5 sends to a proxy) against a native w9xproxy build, with local HTTPS and
plain-HTTP test sites behind it. No internet access needed.

usage: tests/test_proxy.py build/posix/w9xproxy
"""
import hashlib
import os
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PROXY = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build/posix/w9xproxy")
WORK = os.path.join(ROOT, "build", "posix", "proxy-test")
BASE = int(os.environ.get("PROXY_TEST_PORT", "45400"))
P_PROXY, P_TLS, P_TLS_BAD, P_PLAIN, P_CLOSED = BASE, BASE + 1, BASE + 2, BASE + 3, BASE + 4
P_TLS_ONCE = BASE + 5
P_SNTP = BASE + 6

PASS = FAIL = 0
procs = []


def ok(cond, desc, info=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("ok   - " + desc)
    else:
        FAIL += 1
        print("FAIL - " + desc + (("\n       " + info.replace("\n", "\n       ")) if info else ""))


def sh(*args):
    subprocess.run(args, cwd=WORK, check=True, capture_output=True)


def make_pki():
    os.makedirs(WORK, exist_ok=True)
    if os.path.exists(os.path.join(WORK, "srv.pem")):
        return
    with open(os.path.join(WORK, "ext.cnf"), "w") as f:
        f.write("[srv]\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
                "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n")
    sh("openssl", "ecparam", "-name", "prime256v1", "-out", "p256.param")
    for ca in ("ca", "ca_other"):
        sh("openssl", "req", "-x509", "-new", "-nodes", "-newkey", "ec:p256.param",
           "-keyout", ca + ".key", "-out", ca + ".pem", "-days", "3650",
           "-subj", "/CN=W9XPROXY test " + ca,
           "-addext", "basicConstraints=critical,CA:TRUE",
           "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for srv, ca in (("srv", "ca"), ("srv_bad", "ca_other")):
        sh("openssl", "req", "-new", "-nodes", "-newkey", "ec:p256.param",
           "-keyout", srv + ".key", "-out", srv + ".csr", "-subj", "/CN=localhost")
        sh("openssl", "x509", "-req", "-in", srv + ".csr", "-CA", ca + ".pem",
           "-CAkey", ca + ".key", "-CAcreateserial", "-out", srv + ".pem",
           "-days", "365", "-extfile", "ext.cnf", "-extensions", "srv")


def wait_port(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def start(args, port, log, env=None):
    p = subprocess.Popen(args, cwd=WORK, stdout=open(os.path.join(WORK, log), "w"),
                         stderr=subprocess.STDOUT,
                         env=dict(os.environ, **env) if env else None)
    procs.append(p)
    if not wait_port(port):
        raise RuntimeError("did not start: %s (see %s)" % (args, log))
    return p


def stop(p):
    p.terminate()
    try:
        p.wait(5)
    except subprocess.TimeoutExpired:
        p.kill()
    procs.remove(p)


def browser(raw, port=P_PROXY):
    """Send a raw request as an old browser would; return (status, headers, body)."""
    s = socket.create_connection(("127.0.0.1", port), 10)
    s.settimeout(20)
    s.sendall(raw)
    data = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    s.close()
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        status = 0
    headers = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(":")
        headers.setdefault(k.strip().lower(), []).append(v.strip())
    return status, headers, body, lines[0]


def get(url, extra=b""):
    return browser(b"GET " + url.encode() + b" HTTP/1.0\r\n"
                   b"User-Agent: Mozilla/4.0 (compatible; MSIE 5.01; Windows 98)\r\n"
                   b"Accept: */*\r\nProxy-Connection: Keep-Alive\r\n" + extra + b"\r\n")


def proxy_args(*more):
    return [PROXY, "-p", str(P_PROXY), "--seed", "proxy.rnd", "--ca", "ca.pem",
            "--upgrade-localhost"] + list(more)


def main():
    if not os.path.exists(PROXY):
        sys.exit("build the proxy first: make tool")
    make_pki()
    tls = start([sys.executable, os.path.join(HERE, "https_server.py"), "srv.pem",
                 "srv.key", str(P_TLS)], P_TLS, "tls.log")
    bad = start([sys.executable, os.path.join(HERE, "https_server.py"), "srv_bad.pem",
                 "srv_bad.key", str(P_TLS_BAD)], P_TLS_BAD, "bad.log")
    plain = start([sys.executable, os.path.join(HERE, "https_server.py"), "--plain",
                   str(P_PLAIN)], P_PLAIN, "plain.log")
    want_big = open(os.path.join(WORK, "tls.log")).read().split()[2] \
        if os.path.getsize(os.path.join(WORK, "tls.log")) else None

    # --- Proxy upgrading to the trusted HTTPS site ---------------------------
    px = start(proxy_args("--https-port", str(P_TLS), "--http-port", str(P_PLAIN)),
               P_PROXY, "proxy.log")

    st, h, body, sl = get("http://localhost/hello")
    ok(st == 200 and body == b"Win9XTLS says hello over TLS\n", "http:// fetched over HTTPS", sl)
    ok(sl.startswith("HTTP/1.0 200"), "answers old browsers in HTTP/1.0", sl)
    ok(h.get("connection") == ["close"], "Connection: close to the browser", str(h))
    ok(h.get("content-length") == ["29"], "Content-Length kept for unmodified body", str(h))

    st, h, body, sl = get("http://localhost/hello")
    time.sleep(0.2)
    log = open(os.path.join(WORK, "proxy.log")).read()
    ok(st == 200 and "https-reused" in log, "second request reuses the TLS connection", log)

    st, h, body, sl = get("http://localhost/page")
    ok(st == 200 and b'HREF="http://localhost/hello"' in body and
       b'SRC="http://EXAMPLE.ORG/pic.gif"' in body and
       b'"http://cdn.example/x.js"' in body, "https:// links rewritten (across chunk boundaries)",
       body.decode("latin-1"))
    ok(b"https://" not in body.lower() and b"http://already.plain/" in body and
       b"httpx://not-a-link/" in body, "only https:// is touched", body.decode("latin-1"))
    ok("content-length" not in h and "transfer-encoding" not in h,
       "rewritten/chunked body sent close-delimited", str(h))

    st, h, body, sl = get("http://localhost/redir")
    ok(st == 302 and h.get("location") == ["http://localhost/hello"], "redirect Location rewritten", str(h))

    st, h, body, sl = get("http://localhost/cookie")
    ok(h.get("set-cookie") == ["sid=abc123; Path=/; HttpOnly"], "Secure flag removed from cookies", str(h))
    ok("strict-transport-security" not in h and "alt-svc" not in h, "HSTS / Alt-Svc dropped", str(h))
    ok(h.get("x-kept") == ["yes"], "other headers passed through", str(h))

    st, h, body, sl = get("http://localhost/big")
    ok(st == 200 and len(body) == 1 << 20 and
       (want_big is None or hashlib.sha256(body).hexdigest() == want_big),
       "1 MiB binary download is byte-exact and not rewritten", "%d bytes" % len(body))

    st, h, body, sl = get("http://localhost/chunked")
    ok(st == 200 and body == b"chunked transfer over TLS works on Win9XTLS\n", "chunked upstream decoded")

    st, h, body, sl = get("http://localhost/longheader")
    ok(st == 200 and body == b"long headers\n" and "content-security-policy" not in h,
       "8 KB header handled (CSP dropped)", str(list(h)))

    st, h, body, sl = browser(b"HEAD http://localhost/hello HTTP/1.0\r\n\r\n")
    ok(st == 200 and body == b"", "HEAD request", sl)

    form = b"name=Win98&msg=hello+world"
    st, h, body, sl = browser(b"POST http://localhost/echo HTTP/1.0\r\n"
                              b"Content-Type: application/x-www-form-urlencoded\r\n"
                              b"Content-Length: %d\r\nReferer: http://localhost/form\r\n"
                              b"Proxy-Connection: Keep-Alive\r\nAccept-Encoding: gzip, deflate\r\n"
                              b"Cookie: sid=abc123\r\n\r\n%s" % (len(form), form))
    text = body.decode("latin-1")
    ok(st == 200 and "method=POST" in text and "body=" + form.decode() in text,
       "POST body forwarded", text)
    ok("referer=https://localhost/form" in text, "Referer rewritten to https://", text)
    ok("accept-encoding=identity" in text and "proxy-connection=None" in text,
       "hop-by-hop / encoding headers cleaned", text)
    ok("cookie=sid=abc123" in text and "host=localhost\n" in text, "Cookie and Host sent", text)
    log = open(os.path.join(WORK, "proxy.log")).read()
    ok("connect " in log and "wait " in log and "transfer " in log, "log shows connect/wait/transfer timing", log[-400:])

    # IE 3 reads ~16 KB of an image it cannot display, then hangs up. The
    # proxy should finish small downloads so the next request reuses the
    # connection instead of paying for a new TLS handshake.
    s = socket.create_connection(("127.0.0.1", P_PROXY), 10)
    s.sendall(b"GET http://localhost/medium HTTP/1.0\r\n\r\n")
    got = b""
    while len(got) < 16384:
        chunk = s.recv(4096)
        if not chunk:
            break
        got += chunk
    s.close()
    time.sleep(0.5)
    st, h, body, sl = get("http://localhost/hello")
    time.sleep(0.2)
    lines = open(os.path.join(WORK, "proxy.log")).read().splitlines()
    hello = [l for l in lines if l.startswith("GET http://localhost/hello")]
    ok(st == 200 and hello and "https-reused" in hello[-1] and
       any("finished the download" in l for l in lines),
       "browser abandoning a small download keeps the connection reusable",
       "\n".join(lines[-6:]))

    st, h, body, sl = browser(b'GET http://localhost/wiki/" HTTP/1.0\r\n\r\n')
    ok(st == 400, "URL with a raw quote rejected without fetching", sl)

    st, h, body, sl = get("http://localhost/missing")
    ok(st == 404, "upstream 404 passed through", sl)

    # Server closes a kept-alive connection; next request must still work.
    get("http://localhost/closeafter")
    time.sleep(0.3)
    st, h, body, sl = get("http://localhost/hello")
    ok(st == 200 and body.startswith(b"Win9XTLS says hello"), "recovers after server closed a pooled connection", sl)
    time.sleep(0.2)
    lines = open(os.path.join(WORK, "proxy.log")).read().splitlines()
    hello = [l for l in lines if l.startswith("GET http://localhost/hello")]
    ok(hello and "https-resumed" in hello[-1],
       "new connection to a known site resumes the TLS session", "\n".join(lines[-4:]))

    # A session is only ever offered to the host it was verified for: the
    # same server reached by IP address must get a full handshake, and the
    # certificate (valid for "localhost" only) must be rejected.
    st, h, body, sl = get("https://127.0.0.1:%d/hello" % P_TLS)
    ok(st == 502 and b"Certificate problem" in body and b"Win9XTLS says hello" not in body,
       "session for one host name is not reused for another", body.decode("latin-1")[:300])

    # Plain passthrough for explicit ports and IP addresses.
    st, h, body, sl = get("http://127.0.0.1:%d/hello" % P_PLAIN)
    ok(st == 200 and body.startswith(b"Win9XTLS"), "explicit port / IP passes through as plain HTTP", sl)
    st, h, body, sl = get("http://127.0.0.1:%d/page" % P_PLAIN)
    ok(b'HREF="https://localhost/hello"' in body, "plain passthrough is not rewritten", body.decode("latin-1"))

    st, h, body, sl = browser(b"CONNECT localhost:443 HTTP/1.0\r\n\r\n")
    ok(st == 501 and b"http://" in body, "CONNECT explained with an error page", sl)
    ok(len(body) > 1024, "error pages are padded past IE's 512-byte friendly-error limit",
       "%d bytes" % len(body))
    # Browser sends more than the proxy reads (e.g. a TLS ClientHello right
    # after CONNECT). An abrupt close then resets the connection and cuts off
    # the end of the page; the proxy must close gracefully.
    full = True
    for _ in range(5):
        st, h, body, sl = browser(b"CONNECT example.com:443 HTTP/1.0\r\n\r\n" +
                                  b"\x16\x03\x01" + b"\xAA" * 4000)
        full = full and st == 501 and b"</HTML>" in body
    ok(full, "complete error page even when the browser sent unread data", sl)

    st, h, body, sl = get("http://w9xproxy/")
    ok(st == 200 and b"W9XPROXY" in body and b"TLS handshakes" in body, "status page", sl)
    st, h, body, sl = browser(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")
    ok(st == 200 and b"is running" in body, "direct (non-proxy) request shows status", sl)

    st, h, body, sl = browser(b"GARBAGE\r\n\r\n")
    ok(st == 400, "malformed request rejected", sl)

    st, h, body, sl = get("http://no-such-host.invalid/")
    ok(st == 502 and b"not found" in body.lower(), "unknown host gives an error page", sl)
    stop(px)

    # --- Untrusted certificate: error page, never a downgrade ---------------
    px = start(proxy_args("--https-port", str(P_TLS_BAD), "--http-port", str(P_PLAIN)),
               P_PROXY, "proxy_bad.log")
    st, h, body, sl = get("http://localhost/hello")
    ok(st == 502 and b"Certificate problem" in body and b"Win9XTLS says hello" not in body,
       "untrusted certificate -> error page, no plain-HTTP fallback", body.decode("latin-1")[:400])
    stop(px)

    # --- Site without HTTPS: fallback (and --no-fallback) --------------------
    px = start(proxy_args("--https-port", str(P_CLOSED), "--http-port", str(P_PLAIN)),
               P_PROXY, "proxy_fb.log")
    st, h, body, sl = get("http://localhost/hello")
    time.sleep(0.2)
    ok(st == 200 and body.startswith(b"Win9XTLS") and
       "fallback-http" in open(os.path.join(WORK, "proxy_fb.log")).read(),
       "no HTTPS on site -> falls back to plain HTTP", sl)
    stop(px)
    px = start(proxy_args("--https-port", str(P_CLOSED), "--http-port", str(P_PLAIN),
                          "--no-fallback"), P_PROXY, "proxy_nofb.log")
    st, h, body, sl = get("http://localhost/hello")
    ok(st == 502, "--no-fallback refuses plain HTTP", sl)
    stop(px)

    # --- --user-agent ----------------------------------------------------------
    px = start(proxy_args("--https-port", str(P_TLS), "--user-agent", "Mozilla/5.0 Test"),
               P_PROXY, "proxy_ua.log")
    st, h, body, sl = browser(b"POST http://localhost/echo HTTP/1.0\r\n"
                              b"User-Agent: Mozilla/4.0 (compatible; MSIE 5.01; Windows 98)\r\n"
                              b"Content-Length: 0\r\n\r\n")
    text = body.decode("latin-1")
    ok("user-agent=Mozilla/5.0 Test\n" in text and "MSIE" not in text,
       "--user-agent replaces the browser's User-Agent", text)
    stop(px)

    # --- resumption with a server that sends no ticket on resumed connections -
    once = start([sys.executable, os.path.join(HERE, "https_server.py"), "srv.pem",
                  "srv.key", str(P_TLS_ONCE), "--tickets-once"], P_TLS_ONCE, "once.log")
    px = start(proxy_args("--https-port", str(P_TLS_ONCE)), P_PROXY, "proxy_once.log")
    for i in range(3):
        get("http://localhost/hello")
        get("http://localhost/closeafter")      # forces a new connection
    st, h, body, sl = get("http://localhost/hello")
    time.sleep(0.2)
    lines = [l for l in open(os.path.join(WORK, "proxy_once.log")).read().splitlines()
             if l.startswith("GET http://localhost/hello")]
    ok(st == 200 and len(lines) == 4 and all("https-resumed" in l for l in lines[1:]),
       "keeps resuming when the server sends no new ticket", "\n".join(lines))
    stop(px)
    stop(once)

    # --- --auto-clock: this "PC" is 10 years behind ---------------------------
    skew = {"W9XTLS_TEST_CLOCK_SKEW": "-315360000"}
    sntp = subprocess.Popen([sys.executable, os.path.join(HERE, "fake_sntp.py"),
                             str(P_SNTP), "now"], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    procs.append(sntp)
    px = start(proxy_args("--https-port", str(P_TLS)), P_PROXY, "proxy_skew.log", skew)
    st, h, body, sl = get("http://localhost/hello")
    ok(st == 502 and b"Certificate problem" in body and b"--auto-clock" in body,
       "wrong clock: certificate page suggests --auto-clock", body.decode("latin-1")[:300])
    stop(px)
    px = start(proxy_args("--https-port", str(P_TLS), "--auto-clock", "--sntp",
                          "127.0.0.1:%d" % P_SNTP), P_PROXY, "proxy_clock.log", skew)
    st, h, body, sl = get("http://localhost/hello")
    ok(st == 200 and body.startswith(b"Win9XTLS says hello"),
       "--auto-clock: internet time fixes the certificate check", sl)
    st, h, body, sl = get("http://w9xproxy/")
    ok(st == 200 and b"internet time (SNTP)" in body and b"clock is 3650 days slow" in body,
       "status page shows the clock correction", body.decode("latin-1")[-600:])
    stop(px)
    stop(sntp)

    # --- Parallel browser connections ------------------------------------------
    px = start(proxy_args("--https-port", str(P_TLS)), P_PROXY, "proxy_par.log")
    slow = {}

    def fetch_slow():
        slow["r"] = get("http://localhost/slow3")
        slow["t"] = time.time()

    ts = threading.Thread(target=fetch_slow)
    ts.start()
    time.sleep(0.5)
    t0 = time.time()
    st, h, body, sl = get("http://localhost/hello")
    t_fast = time.time() - t0
    ok(st == 200 and t_fast < 2.0 and ts.is_alive(),
       "a slow download doesn't hold up another request (%.2f s)" % t_fast, sl)
    ts.join()
    ok(slow["r"][0] == 200 and slow["r"][2] == b"x" * 15, "the slow download completes",
       repr(slow["r"][3]))

    # A fresh proxy (empty pool), so the burst has to open connections; the
    # site's connection counter is read directly, not through the proxy.
    stop(px)
    px = start(proxy_args("--https-port", str(P_TLS)), P_PROXY, "proxy_par2.log")

    def direct_conns():
        import ssl
        ctx = ssl.create_default_context(cafile=os.path.join(WORK, "ca.pem"))
        with socket.create_connection(("127.0.0.1", P_TLS), 10) as raw:
            with ctx.wrap_socket(raw, server_hostname="localhost") as tl:
                tl.sendall(b"GET /conns HTTP/1.0\r\nHost: localhost\r\n\r\n")
                data = b""
                while True:
                    c = tl.recv(4096)
                    if not c:
                        break
                    data += c
        tail = data.partition(b"\r\n\r\n")[2]
        return int(tail) if tail.isdigit() else -1

    before = direct_conns()
    results = [None] * 10

    def fetch_one(i):
        results[i] = get("http://localhost/big" if i % 3 == 0 else "http://localhost/hello")

    workers = [threading.Thread(target=fetch_one, args=(i,)) for i in range(10)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    good = sum(1 for i, r in enumerate(results) if r and r[0] == 200 and
               (r[2] == b"Win9XTLS says hello over TLS\n" if i % 3 else
                len(r[2]) == 1 << 20 and
                (want_big is None or hashlib.sha256(r[2]).hexdigest() == want_big)))
    ok(good == 10, "10 parallel requests, all byte-exact (%d good)" % good)
    after = direct_conns()
    new = after - before - 1          # minus our own direct connection
    ok(before >= 0 and 1 <= new <= 4,
       "at most 4 connections to one site at once (%d opened for 10 requests)" % new)
    st, h, body, sl = get("http://w9xproxy/")
    ok(st == 200 and b"Browser connections now" in body, "status page shows browser connections")
    stop(px)

    # --- --no-rewrite ----------------------------------------------------------
    px = start(proxy_args("--https-port", str(P_TLS), "--no-rewrite"), P_PROXY, "proxy_nr.log")
    st, h, body, sl = get("http://localhost/page")
    ok(b'HREF="https://localhost/hello"' in body, "--no-rewrite leaves pages alone", body.decode("latin-1"))
    stop(px)

    for p in list(procs):
        stop(p)
    print("\nproxy tests: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        for p in list(procs):
            p.kill()
    sys.exit(rc)
