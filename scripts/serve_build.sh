#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Serve a build directory over plain HTTP so Windows 9x (in UTM/86Box or on
# a real PC on your LAN) can download it with Internet Explorer.
#
#   scripts/serve_build.sh build/watcom [port]
#
# In the guest, browse to http://<your Mac's IP>:8098/ . With UTM/QEMU user
# networking the host is usually reachable at 10.0.2.2.
DIR=${1:-build/watcom}
PORT=${2:-8098}
echo "Serving $DIR on port $PORT (Ctrl-C to stop)"
cd "$DIR" && exec python3 -m http.server "$PORT"
