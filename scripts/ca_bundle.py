#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Manage Win9XTLS's built-in root certificates.

Windows 9x's own certificate store is decades out of date, so Win9XTLS ships
its own small set of trust anchors, compiled into the library.

  select    Copy the roots named in certs/roots.txt out of a modern CA store
            (a directory of PEM/.crt files, or a single PEM bundle such as
            curl's cacert.pem) into certs/roots/.
  generate  Turn certs/roots/*.pem into src/ca_bundle_data.c and refresh
            certs/MANIFEST.md (fingerprints, subjects, expiry dates).
  check     Warn about roots expiring within N days (default 5 years).

Only the Python standard library is used; `openssl` on PATH is used for
subject names and dates when available (macOS ships LibreSSL's openssl).
"""
import argparse
import base64
import datetime as dt
import hashlib
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CERT_DIR = os.path.join(ROOT, "certs", "roots")
NAMES_FILE = os.path.join(ROOT, "certs", "roots.txt")
OUT_C = os.path.join(ROOT, "src", "ca_bundle_data.c")
MANIFEST = os.path.join(ROOT, "certs", "MANIFEST.md")

PEM_RE = re.compile(
    rb"-----BEGIN CERTIFICATE-----\s*(.+?)\s*-----END CERTIFICATE-----", re.S)


def pem_blocks(data):
    return [base64.b64decode(b"".join(m.group(1).split()))
            for m in PEM_RE.finditer(data)]


def der_to_pem(der):
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + \
        "\n-----END CERTIFICATE-----\n"


def openssl_info(der):
    """Return (subject, not_after) using the openssl CLI, or (None, None)."""
    exe = shutil.which("openssl")
    if not exe:
        return None, None
    try:
        out = subprocess.run(
            [exe, "x509", "-inform", "DER", "-noout", "-subject", "-enddate",
             "-nameopt", "RFC2253"],
            input=der, capture_output=True, check=True).stdout.decode()
    except (subprocess.CalledProcessError, OSError):
        return None, None
    subject = not_after = None
    for line in out.splitlines():
        if line.startswith("subject="):
            subject = line[len("subject="):].strip()
        elif line.startswith("notAfter="):
            not_after = dt.datetime.strptime(
                line[len("notAfter="):].strip().replace("  ", " "),
                "%b %d %H:%M:%S %Y %Z")
    return subject, not_after


def common_name(subject):
    if not subject:
        return None
    m = re.search(r"(?:^|,)CN=((?:\\.|[^,])+)", subject)
    if m:
        return m.group(1).replace("\\", "")
    m = re.search(r"(?:^|,)OU=((?:\\.|[^,])+)", subject)
    return m.group(1).replace("\\", "") if m else subject


def display_name(subject):
    """CN, plus OU when present (several GlobalSign roots share one CN)."""
    cn = common_name(subject)
    if not subject or not cn:
        return cn
    m = re.search(r"(?:^|,)OU=((?:\\.|[^,])+)", subject)
    if m and m.group(1).replace("\\", "") != cn and "CN=" in subject:
        return "%s (%s)" % (cn, m.group(1).replace("\\", ""))
    return cn


def safe_filename(name):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") + ".pem"


def read_names():
    names = []
    with open(NAMES_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                names.append(line)
    return names


def cmd_select(args):
    wanted = read_names()
    sources = []
    if os.path.isdir(args.source):
        for fn in sorted(os.listdir(args.source)):
            p = os.path.join(args.source, fn)
            if os.path.isfile(p):
                with open(p, "rb") as f:
                    sources.extend(pem_blocks(f.read()))
    else:
        with open(args.source, "rb") as f:
            sources = pem_blocks(f.read())
    if not sources:
        sys.exit("no PEM certificates found in %s" % args.source)

    by_cn = {}
    for der in sources:
        subject, _ = openssl_info(der)
        cn = common_name(subject)
        if cn:
            by_cn.setdefault(cn, []).append(der)

    os.makedirs(CERT_DIR, exist_ok=True)
    missing = []
    for name in wanted:
        ders = by_cn.get(name)
        if not ders:
            missing.append(name)
            continue
        for i, der in enumerate(ders):
            fn = safe_filename(name if i == 0 else "%s_%d" % (name, i + 1))
            with open(os.path.join(CERT_DIR, fn), "w") as f:
                f.write(der_to_pem(der))
            print("selected", name)
    if missing:
        print("\nNOT FOUND in source (check spelling or source age):")
        for m in missing:
            print("  ", m)
        return 1
    return 0


def load_roots():
    roots = []
    for fn in sorted(os.listdir(CERT_DIR)):
        if not fn.endswith(".pem"):
            continue
        with open(os.path.join(CERT_DIR, fn), "rb") as f:
            for der in pem_blocks(f.read()):
                subject, not_after = openssl_info(der)
                roots.append({
                    "file": fn, "der": der,
                    "name": display_name(subject) or fn[:-4],
                    "subject": subject or "?",
                    "not_after": not_after,
                    "sha256": hashlib.sha256(der).hexdigest(),
                })
    return roots


def c_string(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def cmd_generate(args):
    roots = load_roots()
    if not roots:
        sys.exit("no roots in %s; run `select` first" % CERT_DIR)
    today = args.date or dt.date.today().isoformat()

    out = []
    out.append("/* GENERATED by scripts/ca_bundle.py -- DO NOT EDIT. */")
    out.append("/* SPDX-License-Identifier: GPL-3.0-or-later */")
    out.append('#include "w9x_ca_bundle.h"')
    out.append("")
    out.append("const char w9x_ca_bundle_generated[] = %s;" % c_string(today))
    out.append("const unsigned w9x_ca_bundle_count = %du;" % len(roots))
    out.append("")
    out.append("const char *const w9x_ca_bundle_name[] = {")
    for r in roots:
        out.append("    %s," % c_string(r["name"]))
    out.append("};")
    out.append("")
    offsets, off = [], 0
    for r in roots:
        offsets.append(off)
        off += len(r["der"])
    out.append("const unsigned long w9x_ca_bundle_offset[] = {")
    out.append("    " + ", ".join("%dUL" % o for o in offsets))
    out.append("};")
    out.append("const unsigned short w9x_ca_bundle_length[] = {")
    out.append("    " + ", ".join("%du" % len(r["der"]) for r in roots))
    out.append("};")
    out.append("")
    out.append("/* %d bytes of DER */" % off)
    out.append("const unsigned char w9x_ca_bundle_der[] = {")
    for r in roots:
        out.append("    /* %s */" % r["name"].replace("*/", "* /"))
        der = r["der"]
        for i in range(0, len(der), 16):
            out.append("    " + ",".join("0x%02x" % b for b in der[i:i + 16]) + ",")
    out.append("};")
    with open(OUT_C, "w", newline="\n") as f:
        f.write("\n".join(out) + "\n")

    md = ["# Built-in root certificates", "",
          "Generated %s by `scripts/ca_bundle.py generate` from `certs/roots/`." % today,
          "", "| Name | Expires | SHA-256 fingerprint |", "|---|---|---|"]
    for r in roots:
        exp = r["not_after"].strftime("%Y-%m-%d") if r["not_after"] else "?"
        md.append("| %s | %s | `%s` |" % (r["name"], exp, r["sha256"]))
    md.append("")
    md.append("Total: %d roots, %d bytes of DER compiled into the library." % (len(roots), off))
    with open(MANIFEST, "w", newline="\n") as f:
        f.write("\n".join(md) + "\n")
    print("wrote %s (%d roots, %d bytes)" % (os.path.relpath(OUT_C, ROOT), len(roots), off))
    return 0


def cmd_check(args):
    roots = load_roots()
    horizon = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None) + dt.timedelta(days=args.days)
    bad = 0
    for r in roots:
        if r["not_after"] is None:
            print("?? %s: expiry unknown (openssl not found)" % r["name"])
        elif r["not_after"] < horizon:
            print("EXPIRING %s on %s" % (r["name"], r["not_after"].date()))
            bad += 1
    print("%d roots checked, %d expiring within %d days" % (len(roots), bad, args.days))
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("select", help="pick roots from a modern CA store")
    s.add_argument("source", help="directory of PEM files or a PEM bundle")
    g = sub.add_parser("generate", help="write src/ca_bundle_data.c")
    g.add_argument("--date", help="override the generation date (YYYY-MM-DD)")
    c = sub.add_parser("check", help="report roots expiring soon")
    c.add_argument("--days", type=int, default=5 * 365)
    args = ap.parse_args()
    return {"select": cmd_select, "generate": cmd_generate, "check": cmd_check}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
