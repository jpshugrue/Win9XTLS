#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for scripts/check_win9x_imports.py using synthetic PE32 files."""
import os
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import check_win9x_imports as chk  # noqa: E402


def build_pe(imports):
    """Build a minimal PE32 image whose only content is an import table.
    imports: list of (dll, [names]) ; a name may be an int for an ordinal."""
    sect_rva, sect_raw = 0x1000, 0x200
    # Layout inside the section: descriptors, then ILTs, then names.
    n = len(imports)
    desc_size = 20 * (n + 1)
    ilt_off = desc_size
    ilts = []
    pos = ilt_off
    for _, funcs in imports:
        ilts.append(pos)
        pos += 4 * (len(funcs) + 1)
    blob = bytearray(pos)
    names_area = bytearray()

    def add_name(b):
        o = pos + len(names_area)
        names_area.extend(b)
        return o

    for i, (dll, funcs) in enumerate(imports):
        dll_off = add_name(dll.encode() + b"\0")
        entries = []
        for f in funcs:
            if isinstance(f, int):
                entries.append(0x80000000 | f)
            else:
                o = add_name(b"\0\0" + f.encode() + b"\0")
                entries.append(sect_rva + o)
        for j, e in enumerate(entries):
            struct.pack_into("<I", blob, ilts[i] + 4 * j, e)
        struct.pack_into("<IIIII", blob, 20 * i, sect_rva + ilts[i], 0, 0,
                         sect_rva + dll_off, sect_rva + ilts[i])
    section = bytes(blob) + bytes(names_area)

    pe_off = 0x80
    hdr = bytearray(sect_raw)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, pe_off)
    hdr[pe_off:pe_off + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", hdr, pe_off + 4, 0x14C, 1, 0, 0, 0, 224, 0x102)
    opt = pe_off + 24
    struct.pack_into("<H", hdr, opt, 0x10B)
    struct.pack_into("<I", hdr, opt + 92, 16)
    struct.pack_into("<II", hdr, opt + 96 + 8, sect_rva, len(blob))
    sh = opt + 224
    struct.pack_into("<8sIIII", hdr, sh, b".idata", len(section), sect_rva,
                     len(section), sect_raw)
    return bytes(hdr) + section


def run(imports):
    with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
        f.write(build_pe(imports))
        path = f.name
    try:
        return chk.check(path)
    finally:
        os.unlink(path)


def main():
    fails = 0

    imps, errs, warns, notes = run([("KERNEL32.dll", ["GetTickCount", "LoadLibraryA"]),
                             ("WS2_32.dll", ["socket", 23]),
                             ("msvcrt.dll", ["printf"])])
    if errs or warns:
        print("FAIL clean image flagged:", errs, warns); fails += 1
    if [n.split(":")[0] for n in notes] != ["msvcrt.dll", "ws2_32.dll"]:
        print("FAIL Winsock 2 / MSVCRT notes:", notes); fails += 1
    if imps.get("ws2_32.dll") != ["socket", "#23"]:
        print("FAIL import parsing:", imps); fails += 1

    _, errs, _, _ = run([("WS2_32.dll", ["getaddrinfo"]),
                      ("KERNEL32.dll", ["GetTickCount64"])])
    if len(errs) != 2:
        print("FAIL XP-only functions not flagged:", errs); fails += 1

    _, errs, _, _ = run([("api-ms-win-crt-runtime-l1-1-0.dll", ["_initterm"]),
                      ("ucrtbase.dll", ["malloc"])])
    if len(errs) != 2:
        print("FAIL modern DLLs not flagged:", errs); fails += 1

    _, errs, warns, _ = run([("KERNEL32.dll", ["CreateFileW", "MultiByteToWideChar"])])
    if errs or warns != ["kernel32.dll!CreateFileW: Unicode API, usually a stub on Win9x"]:
        print("FAIL wide-API warning:", errs, warns); fails += 1

    _, errs, _, _ = run([("msvcrt.dll", ["__mb_cur_max_func"])])
    if len(errs) != 1:
        print("FAIL msvcrt 7+ function not flagged:", errs); fails += 1

    _, errs, warns, _ = run([("KERNEL32.dll", ["IsDebuggerPresent", "GetTickCount"])])
    if errs or warns != ["kernel32.dll!IsDebuggerPresent: Windows 98/ME only, missing on Windows 95"]:
        print("FAIL Win95 warning:", errs, warns); fails += 1

    print("import checker tests: %s" % ("all passed" if not fails else "%d failed" % fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
