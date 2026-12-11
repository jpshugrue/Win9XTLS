#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Receive files (or pasted text) from a Windows 9x machine over HTTP.

86Box and other emulators have no shared clipboard or folders. Run this on
the Mac, then in the guest's Internet Explorer open

    http://10.0.2.2:8099/        (UTM/QEMU or 86Box SLiRP networking)
    http://<Mac's LAN IP>:8099/  (real hardware on your network)

and upload a file or paste text. Everything lands in the output folder.
The page is plain HTML 3.2, so IE 3/4/5 and Netscape 3+ can use it.

usage: scripts/receive_files.py [OUTPUT_DIR] [PORT]   (default: build/received 8099)

Anyone who can reach the port can upload, so only run it while you need it.
"""
import email.parser
import email.policy
import html
import http.server
import os
import re
import sys
import time

OUT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build/received")
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8099
MAX_UPLOAD = 64 * 1024 * 1024

PAGE = """<HTML><HEAD><TITLE>Send to Mac</TITLE></HEAD><BODY>
<H2>Send files to the Mac</H2>%s
<FORM METHOD="POST" ACTION="/" ENCTYPE="multipart/form-data">
<P>File: <INPUT TYPE="FILE" NAME="file" SIZE="40"></P>
<P>Or paste text:<BR><TEXTAREA NAME="text" ROWS="12" COLS="70"></TEXTAREA></P>
<P><INPUT TYPE="SUBMIT" VALUE="Send"></P>
</FORM><P><SMALL>Saved to %s</SMALL></P></BODY></HTML>"""


def safe_name(name):
    # IE on Windows 9x sends the full path ("C:\\W9XTLS\\RESULTS.TXT").
    name = re.split(r"[\\/]", name)[-1]
    name = re.sub(r"[^A-Za-z0-9._ -]", "_", name).strip(" .")
    return name or "upload.bin"


def unique_path(name):
    path = os.path.join(OUT, name)
    base, ext = os.path.splitext(path)
    n = 1
    while os.path.exists(path):
        path = "%s-%d%s" % (base, n, ext)
        n += 1
    return path


class Handler(http.server.BaseHTTPRequestHandler):
    def _page(self, msg=""):
        body = (PAGE % (msg, html.escape(OUT))).encode("latin-1", "replace")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._page()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        ctype = self.headers.get("Content-Type", "")
        if not ctype.startswith("multipart/form-data") or not 0 < length <= MAX_UPLOAD:
            self.send_error(400, "expected a multipart upload under 64 MB")
            return
        raw = self.rfile.read(length)
        msg = email.parser.BytesParser(policy=email.policy.compat32).parsebytes(
            b"Content-Type: " + ctype.encode("latin-1") + b"\r\n\r\n" + raw)
        saved = []
        for part in (msg.get_payload() if msg.is_multipart() else []):
            # Read the raw header: old IE sends Windows paths with
            # backslashes, which header parsers treat as escape characters.
            disp = str(part.get("Content-Disposition", ""))
            m_name = re.search(r'\bname="([^"]*)"', disp)
            m_file = re.search(r'\bfilename="([^"]*)"', disp)
            field = m_name.group(1) if m_name else None
            data = part.get_payload(decode=True) or b""
            if field == "file" and m_file and m_file.group(1) and data:
                path = unique_path(safe_name(m_file.group(1)))
            elif field == "text" and data.strip():
                path = unique_path(time.strftime("pasted-%Y%m%d-%H%M%S.txt"))
            else:
                continue
            with open(path, "wb") as f:
                f.write(data)
            saved.append("%s (%d bytes)" % (os.path.basename(path), len(data)))
            print("received", path, len(data), "bytes", flush=True)
        note = "<P><B>Saved:</B> %s</P>" % html.escape(", ".join(saved)) if saved \
            else "<P><B>Nothing to save</B> - choose a file or paste text.</P>"
        self._page(note)

    def log_message(self, fmt, *args):
        pass


def main():
    os.makedirs(OUT, exist_ok=True)
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print("Receiving into %s" % OUT)
    print("In the guest, open http://10.0.2.2:%d/  (Ctrl-C to stop)" % PORT, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
