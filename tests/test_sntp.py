#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise w9x_sntp.c against a fake local SNTP server."""
import socket
import struct
import subprocess
import sys
import threading
import time

NTP_DELTA = 2208988800
PROBE = sys.argv[1] if len(sys.argv) > 1 else "build/posix/sntp_probe"


def serve(sock, mode):
    try:
        data, addr = sock.recvfrom(512)
    except socket.timeout:
        return
    if len(data) < 48:
        return
    originate = data[40:48]
    now = int(time.time()) + 100 + NTP_DELTA
    stratum = 0 if mode == "unsync" else 2
    if mode == "spoof":
        originate = b"\x00" * 8
    pkt = struct.pack("!BBbbII4s", (0 << 6) | (4 << 3) | 4, stratum, 6, -20,
                      0, 0, b"TEST")
    pkt += struct.pack("!II", now, 0)      # reference
    pkt += originate                       # originate = client transmit
    pkt += struct.pack("!II", now, 0)      # receive
    pkt += struct.pack("!II", now, 0)      # transmit
    sock.sendto(pkt, addr)


def probe(mode):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    s.settimeout(3)
    port = s.getsockname()[1]
    t = threading.Thread(target=serve, args=(s, mode))
    t.start()
    out = subprocess.run([PROBE, "127.0.0.1", str(port)], capture_output=True,
                         text=True, check=True).stdout.split()
    t.join()
    s.close()
    return int(out[0]), int(out[1]), int(out[2])


def main():
    failures = 0
    rc, srv, off = probe("ok")
    if rc != 0 or not 98 <= off <= 102 or abs(srv - (time.time() + 100)) > 5:
        print("FAIL ok case:", rc, srv, off); failures += 1
    rc, _, _ = probe("unsync")
    if rc != -4:
        print("FAIL unsynchronised server not rejected:", rc); failures += 1
    rc, _, _ = probe("spoof")
    if rc != -3:
        print("FAIL spoofed reply not ignored:", rc); failures += 1
    print("sntp tests: %s" % ("all passed" if not failures else "%d failed" % failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
