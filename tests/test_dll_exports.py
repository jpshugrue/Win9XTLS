#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Keeps the DLL interface consistent everywhere it is spelled out:
include/w9xtls.h (the truth), scripts/dll_exports.py (export list),
tests/win9x/dlltest.c (GetProcAddress list), bindings/W9XTLS.BAS (Visual
Basic) and bindings/W9XTLS.PAS (Delphi): same functions, same error codes,
and argument counts that match the __stdcall stack sizes."""
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import dll_exports  # noqa: E402

FAIL = 0


def ok(cond, what, detail=""):
    global FAIL
    if cond:
        print("ok   - " + what)
    else:
        FAIL += 1
        print("FAIL - %s %s" % (what, detail))


def read(*p):
    return open(os.path.join(ROOT, *p), encoding="latin-1", newline="").read()


funcs = dict(dll_exports.functions())
names = set(funcs)
ok(len(funcs) >= 28, "header declares the API (%d functions)" % len(funcs))
ok(funcs.get("w9xtls_connect") == 16 and funcs.get("w9xtls_fetch_mem") == 28 and
   funcs.get("w9xtls_version") == 0, "stack sizes computed from prototypes")

with tempfile.TemporaryDirectory() as d:
    dll_exports.gen(d)
    lnk = open(os.path.join(d, "w9xtls_exports.lnk")).read()
    lbc = open(os.path.join(d, "w9xtls_implib.lbc")).read()
    deff = open(os.path.join(d, "W9XTLS.DEF"), newline="").read()
ok("export w9xtls_connect='_w9xtls_connect@16'" in lnk, "wlink export line")
ok("++_w9xtls_connect@16.'W9XTLS.DLL'..w9xtls_connect" in lbc, "wlib import line")
ok("    w9xtls_fetch_mem@28\r\n" in deff and deff.startswith("; "), "DEF file (CRLF)")

dlltest = set(re.findall(r'"(w9xtls_\w+)"', read("tests", "win9x", "dlltest.c")))
ok(dlltest == names, "W9XDLLT checks every export",
   str(sorted(dlltest ^ names)))

bas = read("bindings", "W9XTLS.BAS")
ok("\r\n" in bas and "\n" not in bas.replace("\r\n", ""), "W9XTLS.BAS has CRLF line ends")
bas_decl = {}
for m in re.finditer(r'Declare (?:Function|Sub) (\w+) Lib "W9XTLS\.DLL"(?: Alias "(\w+)")? \(([^)]*)\)', bas):
    target = m.group(2) or m.group(1)
    args = [a for a in m.group(3).split(",") if a.strip()]
    bas_decl.setdefault(target, []).append((m.group(1), len(args)))
ok(set(bas_decl) == names, "W9XTLS.BAS declares every export", str(sorted(set(bas_decl) ^ names)))
bad = ["%s (%d args)" % (alias, n) for t, lst in bas_decl.items() for alias, n in lst
       if t in funcs and n * 4 != funcs[t]]
ok(not bad, "W9XTLS.BAS argument counts match the C prototypes", str(bad))

pas = read("bindings", "W9XTLS.PAS")
pas_decl = {}
for m in re.finditer(r"(?:function|procedure)\s+(w9xtls_\w+)\s*(\(([^)]*)\))?[^;]*;\s*stdcall;\s*external W9XTLS_DLL;", pas, re.S):
    params = m.group(3) or ""
    n = 0
    for grp in [g for g in params.split(";") if g.strip()]:
        n += len(grp.split(":")[0].replace("var ", "").split(","))
    pas_decl[m.group(1)] = n
ok(set(pas_decl) == names, "W9XTLS.PAS declares every export", str(sorted(set(pas_decl) ^ names)))
bad = ["%s (%d args)" % (f, n) for f, n in pas_decl.items() if f in funcs and n * 4 != funcs[f]]
ok(not bad, "W9XTLS.PAS argument counts match the C prototypes", str(bad))

hdr_codes = dict((k, int(v)) for k, v in
                 re.findall(r"#define (W9XTLS_(?:OK|ERR_\w+|TLS\w*|ABI_VERSION|CLOCK_\w+|POOL_SLOTS))\s+\(?(-?\d+)\)?", read("include", "w9xtls.h")))
bas_codes = dict((k, int(v)) for k, v in re.findall(r"Public Const (W9XTLS_\w+) As Long = (-?\d+)", bas))
pas_codes = dict((k, int(v)) for k, v in re.findall(r"^\s*(W9XTLS_\w+)\s*=\s*(-?\d+);", pas, re.M))
ok(bas_codes == hdr_codes, "W9XTLS.BAS constants match the header",
   str(set(bas_codes.items()) ^ set(hdr_codes.items())))
ok(pas_codes == hdr_codes, "W9XTLS.PAS constants match the header",
   str(set(pas_codes.items()) ^ set(hdr_codes.items())))

print("dll interface tests: %s" % ("all passed" if not FAIL else "%d failed" % FAIL))
sys.exit(1 if FAIL else 0)
