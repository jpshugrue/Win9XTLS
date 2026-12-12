#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Small HTTPS test server for tests/tls_local.sh.

  /hello     short text, Content-Length
  /chunked   chunked transfer-encoding in several pieces
  /big       1 MiB of deterministic bytes (sha256 printed at startup)
  /longheader  an ~8 KB Content-Security-Policy header
  HEAD works on all of them.

usage: https_server.py CERT KEY PORT
"""
import hashlib
import http.server
import ssl
import sys

BIG = bytes((i * 7 + (i >> 8)) & 0xFF for i in range(1 << 20))


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, body, chunked=False, head=False):
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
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
        if self.path == "/hello":
            self._send(b"Win9XTLS says hello over TLS\n", head=head)
        elif self.path == "/chunked":
            self._send(b"chunked transfer over TLS works on Win9XTLS\n",
                       chunked=True, head=head)
        elif self.path == "/longheader":
            self.send_response(200)
            # letsencrypt.org-style multi-KB security header.
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; " + "img-src https://x.example; " * 300)
            self.send_header("Content-Length", "13")
            self.end_headers()
            if not head:
                self.wfile.write(b"long headers\n")
        elif self.path == "/big":
            self._send(BIG, head=head)
        else:
            self.send_error(404)

    def do_GET(self):
        self._route(False)

    def do_HEAD(self):
        self._route(True)


def main():
    cert, key, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print("big sha256", hashlib.sha256(BIG).hexdigest(), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
