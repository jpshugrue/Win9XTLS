#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Consistency checks for the built-in root store."""
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import ca_bundle  # noqa: E402


def main():
    fails = 0

    # Helpers.
    der = bytes(range(200))
    if ca_bundle.pem_blocks(ca_bundle.der_to_pem(der).encode()) != [der]:
        print("FAIL PEM round trip"); fails += 1
    if ca_bundle.common_name("CN=ISRG Root X1,O=Internet Security Research Group,C=US") != "ISRG Root X1":
        print("FAIL CN parse"); fails += 1
    if ca_bundle.common_name("CN=GlobalSign,O=GlobalSign,OU=GlobalSign Root CA - R3") != "GlobalSign":
        print("FAIL CN parse (OU present)"); fails += 1
    if ca_bundle.common_name("OU=Starfield Class 2 Certification Authority,O=X") != \
            "Starfield Class 2 Certification Authority":
        print("FAIL OU fallback"); fails += 1

    # The generated C file matches the PEM files committed in certs/roots/.
    roots = ca_bundle.load_roots()
    with open(ca_bundle.OUT_C) as f:
        c_src = f.read()
    m = re.search(r"w98_ca_bundle_count = (\d+)u", c_src)
    if not m or int(m.group(1)) != len(roots):
        print("FAIL ca_bundle_data.c is stale: run `make cas`"); fails += 1
    else:
        body = c_src.split("w98_ca_bundle_der[] = {", 1)[1]
        blob = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", body))
        expect = b"".join(r["der"] for r in roots)
        if hashlib.sha256(blob).digest() != hashlib.sha256(expect).digest():
            print("FAIL ca_bundle_data.c bytes differ from certs/roots: run `make cas`")
            fails += 1

    print("ca bundle tests: %s" % ("all passed" if not fails else "%d failed" % fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
