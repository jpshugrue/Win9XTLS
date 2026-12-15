#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the streaming gzip decoder (src/w9x_gunzip.c) through
tests/gunzip_probe.c. Usage: test_gunzip.py build/posix/gunzip_probe"""
import gzip
import os
import random
import struct
import subprocess
import sys
import zlib

PROBE = sys.argv[1]
OK, NOMEM, DATA, LIMIT, ABORT, TRUNC = 0, 1, 2, 3, 4, 5
failures = 0


def run(data, limit=0, seed=1):
    p = subprocess.run([PROBE, str(limit), str(seed)], input=data, capture_output=True)
    return p.returncode, p.stdout


def check(desc, data, want_rc, want_out=None, limit=0):
    global failures
    for seed in (1, 2, 3, 77):          # different splits of the same input
        rc, out = run(data, limit, seed)
        if rc != want_rc or (want_out is not None and out != want_out):
            failures += 1
            print("FAIL %s (seed %d): rc %d want %d, %d bytes out" % (desc, seed, rc, want_rc, len(out)))
            return
    print("ok   - " + desc)


def member(payload, flags=0, extra=b"", name=b"", comment=b"", hcrc=False, level=6):
    """A gzip member built by hand, so every header flag can be exercised."""
    fl = flags | (4 if extra else 0) | (8 if name else 0) | (16 if comment else 0) | (2 if hcrc else 0)
    hdr = b"\x1f\x8b\x08" + bytes([fl]) + struct.pack("<I", 1797000000) + b"\x00\x03"
    if extra:
        hdr += struct.pack("<H", len(extra)) + extra
    if name:
        hdr += name + b"\x00"
    if comment:
        hdr += comment + b"\x00"
    if hcrc:
        hdr += struct.pack("<H", zlib.crc32(hdr) & 0xFFFF)
    co = zlib.compressobj(level, zlib.DEFLATED, -15)
    body = co.compress(payload) + co.flush()
    return hdr + body + struct.pack("<II", zlib.crc32(payload), len(payload) & 0xFFFFFFFF)


rnd = random.Random(1234)
text = b"".join(b"Win9XTLS line %d: the quick brown fox\n" % i for i in range(5000))
binary = bytes(rnd.getrandbits(8) for _ in range(70000))      # incompressible

check("gzip module output (text)", gzip.compress(text), OK, text)
check("incompressible data (stored blocks)", gzip.compress(binary), OK, binary)
check("empty payload", gzip.compress(b""), OK, b"")
check("level 1 and level 9", member(text, level=1) + member(text, level=9), OK, text + text)
check("all header fields (EXTRA, NAME, COMMENT, HCRC)",
      member(text, extra=b"AB\x02\x00xy", name=b"earth.json", comment=b"hello", hcrc=True), OK, text)
check("empty EXTRA field", member(b"x" * 100, extra=b"") + b"", OK, b"x" * 100)
check("three concatenated members", member(b"one ") + member(b"two ") + member(b"three"), OK, b"one two three")
check("more than 32 KB back-references", gzip.compress(text * 3), OK, text * 3)

good = gzip.compress(text)
bad_crc = good[:-8] + struct.pack("<I", zlib.crc32(text) ^ 1) + good[-4:]
bad_len = good[:-4] + struct.pack("<I", len(text) + 1)
check("wrong CRC-32 is rejected", bad_crc, DATA)
check("wrong length is rejected", bad_len, DATA)
check("not gzip (plain text)", b"<html>hello</html>", DATA)
check("wrong compression method", b"\x1f\x8b\x07" + good[3:], DATA)
check("reserved flag bits", b"\x1f\x8b\x08\x20" + good[4:], DATA)
check("corrupt deflate data", good[:20] + bytes(b ^ 0x55 for b in good[20:60]) + good[60:], DATA)
check("truncated in the header", good[:5], TRUNC)
check("truncated in the data", good[: len(good) // 2], TRUNC)
check("truncated in the trailer", good[:-3], TRUNC)
check("nothing at all", b"", TRUNC)
check("garbage after a complete member", good + b"junk", DATA)
check("decompressed size limit", gzip.compress(text), LIMIT, limit=1000)
check("limit exactly the size is fine", gzip.compress(text), OK, text, limit=len(text))
bomb = gzip.compress(b"\x00" * (8 << 20))                   # 8 MB of zeros, ~8 KB
check("zip bomb stopped by the limit", bomb, LIMIT, limit=1 << 20)

print("gunzip tests: %s" % ("all passed" if not failures else "%d failed" % failures))
sys.exit(1 if failures else 0)
