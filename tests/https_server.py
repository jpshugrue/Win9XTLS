#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Small HTTPS (or plain HTTP) test server for the TLS and proxy tests.

  /hello       short text, Content-Length
  /chunked     chunked transfer-encoding in several pieces
  /big         1 MiB of deterministic bytes (sha256 printed at startup)
  /longheader  an ~8 KB Content-Security-Policy header
  /page        HTML full of https:// links, sent chunked in 7-byte pieces
               so links straddle chunk boundaries
  /redir       302 to https://localhost/hello
  /redir-rel   302 to /hello           /redir-dot    302 to hello
  /redir-abs   302 to https://localhost:PORT/hello
  /redir-proto 302 to //localhost:PORT/hello
  /redir-http  302 to http://localhost:PORT/hello (must be refused)
  /redir-loop  302 to itself          /redir-chain  301 to /redir-rel
  /slow        100 bytes, one every 200 ms   /slow3  15 of them (3 s)
  /conns       number of connections accepted so far
  /gz          ~38 KB of text, gzip-compressed if the client accepts it
  /gz-bad      the same with a wrong CRC-32   /gz-big  20 times larger
  /bye         answers, then closes the connection without warning
  /cookie      Set-Cookie with Secure, plus HSTS and Alt-Svc headers
  /echo        echoes method, selected request headers and body as text
  /closeafter  keep-alive response, then the server closes the socket
  HEAD works on all of them.

usage: https_server.py CERT KEY PORT     (HTTPS)
       https_server.py --plain PORT      (plain HTTP)
"""
import hashlib
import http.server
import ssl
import gzip
import sys
import time

BIG = bytes((i * 7 + (i >> 8)) & 0xFF for i in range(1 << 20))
PAGE = (b'<HTML><BODY><A HREF="https://localhost/hello">hello</A> '
        b'<IMG SRC="HTTPS://EXAMPLE.ORG/pic.gif"> '
        b'text with http://already.plain/ and httpx://not-a-link/ '
        b'<SCRIPT>var u="https://cdn.example/x.js";</SCRIPT></BODY></HTML>\n')


GZ_TEXT = b"".join(b"Win9XTLS gzip test line %04d\n" % i for i in range(1300))


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    connections = 0                 # TLS connections accepted (for /conns)

    def setup(self):
        Handler.connections += 1
        super().setup()

    def log_message(self, *args):
        pass

    def _send(self, body, chunked=False, head=False, ctype="application/octet-stream",
              extra=()):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        for k, v in extra:
            self.send_header(k, v)
        if chunked:
            self.send_header("Transfer-Encoding", "chunked")
        else:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if head:
            return
        if chunked:
            for i in range(0, len(body), 7):
                piece = body[i:i + 7]
                self.wfile.write(b"%x;ext=1\r\n%s\r\n" % (len(piece), piece))
            self.wfile.write(b"0\r\nX-Trailer: done\r\n\r\n")
        else:
            self.wfile.write(body)

    def _route(self, head):
        p = self.path
        if p == "/hello":
            self._send(b"Win9XTLS says hello over TLS\n", head=head, ctype="text/plain")
        elif p == "/chunked":
            self._send(b"chunked transfer over TLS works on Win9XTLS\n",
                       chunked=True, head=head, ctype="text/plain")
        elif p == "/longheader":
            self._send(b"long headers\n", head=head, ctype="text/plain",
                       extra=[("Content-Security-Policy",
                               "default-src 'self'; " + "img-src https://x.example; " * 300)])
        elif p == "/medium":
            self._send(BIG[:100000], head=head, ctype="image/png")
        elif p == "/big":
            self._send(BIG, head=head)
        elif p == "/page":
            self._send(PAGE, chunked=True, head=head, ctype="text/html; charset=utf-8")
        elif p == "/redir":
            self.send_response(302)
            self.send_header("Location", "https://localhost/hello")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif p.startswith("/redir-"):
            port = self.server.server_address[1]
            to = {"/redir-rel": "/hello", "/redir-dot": "hello",
                  "/redir-abs": "https://localhost:%d/hello" % port,
                  "/redir-proto": "//localhost:%d/hello" % port,
                  "/redir-http": "http://localhost:%d/hello" % port,
                  "/redir-loop": "/redir-loop",
                  "/redir-chain": "/redir-rel"}.get(p)
            if to is None:
                self.send_error(404)
                return
            self.send_response(301 if p == "/redir-chain" else 302)
            self.send_header("Location", to)
            self.send_header("Content-Length", "9")
            self.end_headers()
            if not head:
                self.wfile.write(b"redirect\n")
        elif p in ("/gz", "/gz-bad", "/gz-big"):
            # gzip only if the client asked for it (as real servers do).
            plain = GZ_TEXT if p != "/gz-big" else GZ_TEXT * 20
            accepts = "gzip" in (self.headers.get("Accept-Encoding") or "")
            body = gzip.compress(plain) if accepts else plain
            if accepts and p == "/gz-bad":
                body = body[:-8] + bytes([body[-8] ^ 1]) + body[-7:]   # bad CRC
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            if accepts:
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head:
                self.wfile.write(body)
        elif p == "/conns":
            body = b"%d" % Handler.connections
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if not head:
                self.wfile.write(body)
        elif p == "/bye":
            # Answers, then closes the connection without saying so first.
            body = b"bye"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            self.close_connection = True
        elif p in ("/slow", "/slow3"):
            # Drips one byte every 200 ms for 20 s (/slow3: 3 s): only an
            # overall deadline stops this (each read succeeds well within any
            # timeout).
            n = 100 if p == "/slow" else 15
            self.send_response(200)
            self.send_header("Content-Length", str(n))
            self.end_headers()
            try:
                for _ in range(n):
                    self.wfile.write(b"x")
                    self.wfile.flush()
                    time.sleep(0.2)
            except OSError:
                pass
        elif p == "/cookie":
            self._send(b"cookie set\n", head=head, ctype="text/plain", extra=[
                ("Set-Cookie", "sid=abc123; Path=/; Secure; HttpOnly"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("Alt-Svc", 'h3=":443"'),
                ("X-Kept", "yes")])
        elif p == "/closeafter":
            self._send(b"then close\n", head=head, ctype="text/plain")
            self.close_connection = True
        else:
            self.send_error(404)

    def do_GET(self):
        self._route(False)

    def do_HEAD(self):
        self._route(True)

    def do_POST(self):
        if self.path != "/echo":
            self.send_error(404)
            return
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        out = ["method=" + self.command, "path=" + self.path,
               "host=" + str(self.headers.get("Host")),
               "referer=" + str(self.headers.get("Referer")),
               "accept-encoding=" + str(self.headers.get("Accept-Encoding")),
               "proxy-connection=" + str(self.headers.get("Proxy-Connection")),
               "content-length=" + str(self.headers.get("Content-Length")),
               "cookie=" + str(self.headers.get("Cookie")),
               "user-agent=" + str(self.headers.get("User-Agent")),
               "body=" + body.decode("latin-1")]
        self._send(("\n".join(out) + "\n").encode("latin-1"), ctype="text/plain")


def main():
    if sys.argv[1] == "--plain":
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Handler)
    else:
        cert, key, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        server_class = http.server.ThreadingHTTPServer
        if "--tickets-once" in sys.argv[4:]:
            # TLS 1.3 tickets on the first connection only, like servers that
            # never send a fresh ticket on a resumed connection (seen with
            # Wikipedia); the first tickets stay valid for reuse.
            class OnceServer(http.server.ThreadingHTTPServer):
                def get_request(self):
                    r = super().get_request()
                    ctx.num_tickets = 0
                    return r
            server_class = OnceServer
        srv = server_class(("127.0.0.1", port), Handler)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("big sha256", hashlib.sha256(BIG).hexdigest(), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
