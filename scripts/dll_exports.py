#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Export list for W9XTLS.DLL, derived from include/w9xtls.h.

Every function declared as `W9XTLS_API <type> W9XTLS_CALL name(args);` is
exported under its plain name. Under __stdcall the C symbol is `_name@N`,
where N is the size of the arguments on the stack (4 bytes each: every
parameter in the API is an int, a long, a pointer or a size_t).

  dll_exports.py gen OUTDIR   write OUTDIR/w9xtls_exports.lnk  (wlink)
                                    OUTDIR/w9xtls_implib.lbc   (wlib)
                                    OUTDIR/W9XTLS.DEF          (other compilers)
  dll_exports.py check DLL    verify the DLL exports exactly these names
  dll_exports.py list         print name and stack size
"""
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
HEADER = os.path.join(HERE, "..", "include", "w9xtls.h")

PROTO = re.compile(r"W9XTLS_API\s+[^;(]*?W9XTLS_CALL\s+(w9xtls_\w+)\s*\(([^)]*)\)\s*;", re.S)
WIDE = re.compile(r"\b(double|long\s+long|__int64|float)\b")


def functions(header=HEADER):
    text = open(header).read()
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    out = []
    for name, args in PROTO.findall(text):
        args = " ".join(args.split())
        if args in ("", "void"):
            n = 0
        else:
            parts = args.split(",")
            for a in parts:
                if WIDE.search(a) and "*" not in a:
                    sys.exit("%s: parameter '%s' is not 4 bytes wide" % (name, a.strip()))
            n = 4 * len(parts)
        out.append((name, n))
    if not out:
        sys.exit("no W9XTLS_API functions found in " + header)
    names = [f for f, _ in out]
    if len(set(names)) != len(names):
        sys.exit("duplicate declarations in " + header)
    return out


def gen(outdir):
    funcs = functions()
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "w9xtls_exports.lnk"), "w") as f:
        for name, n in funcs:
            f.write("export %s='_%s@%d'\n" % (name, name, n))
    with open(os.path.join(outdir, "w9xtls_implib.lbc"), "w") as f:
        for name, n in funcs:
            f.write("++_%s@%d.'W9XTLS.DLL'..%s\n" % (name, n, name))
    with open(os.path.join(outdir, "W9XTLS.DEF"), "w", newline="\r\n") as f:
        f.write("; Import definitions for W9XTLS.DLL (generated from w9xtls.h).\n")
        f.write("; MSVC:  lib /def:W9XTLS.DEF /machine:x86 /out:w9xtls_dll.lib\n")
        f.write("; MinGW: dlltool -k -d W9XTLS.DEF -l libw9xtls_dll.a\n")
        f.write("LIBRARY W9XTLS.DLL\nEXPORTS\n")
        for name, n in funcs:
            f.write("    %s@%d\n" % (name, n))
    print("%d exports" % len(funcs))


def pe_exports(path):
    """Names in a PE file's export table."""
    data = open(path, "rb").read()
    if data[:2] != b"MZ":
        sys.exit(path + ": not an MZ/PE file")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        sys.exit(path + ": not a PE file")
    nsect = struct.unpack_from("<H", data, pe + 6)[0]
    optsz = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    if struct.unpack_from("<H", data, opt)[0] != 0x10B:
        sys.exit(path + ": not a 32-bit PE")
    exp_rva, exp_size = struct.unpack_from("<II", data, opt + 96)
    sects = []
    for i in range(nsect):
        o = opt + optsz + 40 * i
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, o + 8)
        sects.append((va, max(vsize, rawsize), rawptr))

    def off(rva):
        for va, size, raw in sects:
            if va <= rva < va + size:
                return rva - va + raw
        raise ValueError("RVA %#x outside sections" % rva)

    if exp_rva == 0:
        return "", []
    e = off(exp_rva)
    name_rva, base, nfuncs, nnames, funcs_rva, names_rva, ords_rva = \
        struct.unpack_from("<IIIIIII", data, e + 12)

    def cstr(rva):
        o = off(rva)
        return data[o:data.index(b"\0", o)].decode("ascii")

    names = [cstr(struct.unpack_from("<I", data, off(names_rva) + 4 * i)[0])
             for i in range(nnames)]
    return cstr(name_rva), names


def check(dll):
    want = [f for f, _ in functions()]
    dllname, have = pe_exports(dll)
    missing = sorted(set(want) - set(have))
    extra = sorted(set(have) - set(want))
    print("%s (%s): %d exports" % (dll, dllname, len(have)))
    for n in missing:
        print("  ERROR   missing export: " + n)
    for n in extra:
        print("  ERROR   unexpected export: " + n)
    decorated = [n for n in have if "@" in n or n.startswith("_")]
    for n in decorated:
        print("  ERROR   decorated export name: " + n)
    if missing or extra or decorated:
        return 1
    print("  OK: exports match w9xtls.h")
    return 0


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "gen":
        gen(sys.argv[2])
        return 0
    if len(sys.argv) == 3 and sys.argv[1] == "check":
        return check(sys.argv[2])
    if len(sys.argv) == 2 and sys.argv[1] == "list":
        for name, n in functions():
            print("%-32s %d" % (name, n))
        return 0
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main())
