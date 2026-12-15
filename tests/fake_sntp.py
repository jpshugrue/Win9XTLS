#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fake SNTP server for the clock fallback tests.

  fake_sntp.py PORT now      answer with the real time
  fake_sntp.py PORT ancient  answer with 2001-01-01 (must be refused)
"""
import socket
import struct
import sys
import time

NTP_DELTA = 2208988800


def main():
    port, mode = int(sys.argv[1]), sys.argv[2]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        data, addr = s.recvfrom(512)
        if len(data) < 48:
            continue
        now = (978307200 if mode == "ancient" else int(time.time())) + NTP_DELTA
        pkt = struct.pack("!BBbbII4s", (0 << 6) | (4 << 3) | 4, 2, 6, -20, 0, 0, b"TEST")
        pkt += struct.pack("!II", now, 0)   # reference
        pkt += data[40:48]                  # originate = client transmit
        pkt += struct.pack("!II", now, 0)   # receive
        pkt += struct.pack("!II", now, 0)   # transmit
        s.sendto(pkt, addr)


if __name__ == "__main__":
    main()
