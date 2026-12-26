#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""List every DLL and function a Win32 .exe/.dll imports.

usage: list_imports.py [--dll NAME] FILE [FILE ...]
  --dll NAME   only that DLL (e.g. --dll msvcrt.dll)
Uses the PE reader from check_win9x_imports.py. Pure standard library.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_win9x_imports import read_imports  # noqa: E402


def main(argv):
    only = None
    if len(argv) > 1 and argv[0] == "--dll":
        only, argv = argv[1].lower(), argv[2:]
    if not argv:
        print(__doc__.strip())
        return 2
    for path in argv:
        with open(path, "rb") as f:
            imports = read_imports(f.read())
        print("== %s" % path)
        shown = False
        for dll, funcs in sorted(imports.items()):
            if only and dll != only:
                continue
            shown = True
            names = sorted(str(fn) for fn in funcs)
            print("  %s (%d): %s" % (dll, len(names), " ".join(names)))
        if not shown:
            print("  (none)" if only is None else "  no imports from %s" % only)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
