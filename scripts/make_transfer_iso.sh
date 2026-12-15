#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Package a build directory as a CD image you can mount in 86Box or UTM, so
# Windows 9x sees the files as drive D: (or similar).
#
#   scripts/make_transfer_iso.sh build/watcom      -> build/watcom/W9XTLS.iso
#
# Uses hdiutil on macOS, otherwise xorriso / genisoimage / mkisofs.
set -eu
SRC=${1:-build/watcom}
ISO=$SRC/W9XTLS.iso   # lower-case: hdiutil appends ".iso" otherwise
STAGE=$SRC/iso-stage

rm -rf "$STAGE" "$ISO"
mkdir -p "$STAGE"
# 8.3 upper-case names keep Windows 9x and plain ISO9660 happy.
for f in "$SRC"/*.exe "$SRC"/*.EXE "$SRC"/*.lib "$SRC"/*.a \
         "$SRC"/dll/*.dll "$SRC"/dll/*.DLL "$SRC"/dll/*.exe "$SRC"/dll/*.EXE \
         "$SRC"/dll/*.DEF bindings/*.BAS bindings/*.PAS include/w9xtls.h; do
  [ -f "$f" ] || continue
  base=$(basename "$f" | tr '[:lower:]' '[:upper:]')
  cp "$f" "$STAGE/$base"
done
if ! ls "$STAGE"/*.EXE >/dev/null 2>&1; then
  rm -rf "$STAGE"
  echo "No .EXE files in $SRC - nothing worth putting on a CD."
  echo "Build them first (make TARGET=watcom), or copy W9XGET.EXE and"
  echo "W9XPROXY.EXE into $SRC."
  exit 1
fi
[ -d tests/win9x ] && cp tests/win9x/*.BAT "$STAGE/" 2>/dev/null || true
cp README.md "$STAGE/README.TXT" 2>/dev/null || true

if command -v hdiutil >/dev/null 2>&1; then
  hdiutil makehybrid -quiet -iso -joliet -default-volume-name W9XTLS -o "$ISO" "$STAGE"
elif command -v xorriso >/dev/null 2>&1; then
  xorriso -as mkisofs -quiet -J -V W9XTLS -o "$ISO" "$STAGE"
elif command -v genisoimage >/dev/null 2>&1; then
  genisoimage -quiet -J -V W9XTLS -o "$ISO" "$STAGE"
elif command -v mkisofs >/dev/null 2>&1; then
  mkisofs -quiet -J -V W9XTLS -o "$ISO" "$STAGE"
else
  echo "no ISO tool found (need hdiutil, xorriso, genisoimage or mkisofs)"; exit 1
fi
rm -rf "$STAGE"
echo "wrote $ISO"
