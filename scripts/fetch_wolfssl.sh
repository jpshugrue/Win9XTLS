#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Get wolfSSL into third_party/wolfssl (a git submodule).
#
#   scripts/fetch_wolfssl.sh
#       After cloning Win9XTLS: checks out exactly the wolfSSL commit this
#       repository pins (same as `git submodule update --init`). Changes
#       nothing in your repository.
#
#   WOLFSSL_TAG=v5.9.5-stable scripts/fetch_wolfssl.sh
#       Maintainers: move the pin to another wolfSSL release and stage the
#       change for commit. Rebuild and run every test before committing.
set -eu
DEFAULT_TAG=v5.9.4-stable
URL=https://github.com/wolfSSL/wolfssl.git
DIR=third_party/wolfssl

cd "$(dirname "$0")/.."

if [ -z "${WOLFSSL_TAG:-}" ]; then
  if git config -f .gitmodules --get "submodule.$DIR.url" >/dev/null 2>&1; then
    # A normal clone: use the pinned commit, shallow if the server allows.
    git submodule update --init --depth 1 "$DIR" 2>/dev/null ||
      git submodule update --init "$DIR"
    echo "wolfSSL ready in $DIR ($(git -C "$DIR" describe --tags 2>/dev/null || git -C "$DIR" rev-parse --short HEAD))."
    exit 0
  fi
  WOLFSSL_TAG=$DEFAULT_TAG    # no submodule yet: set one up at the default
fi

# Maintainer path: (re)pin to WOLFSSL_TAG.
if ! git config -f .gitmodules --get "submodule.$DIR.url" >/dev/null 2>&1; then
  git submodule add --depth 1 "$URL" "$DIR"
else
  git submodule update --init --depth 1 "$DIR" 2>/dev/null ||
    git submodule update --init "$DIR"
fi
git -C "$DIR" fetch --depth 1 origin "refs/tags/$WOLFSSL_TAG:refs/tags/$WOLFSSL_TAG"
git -C "$DIR" -c advice.detachedHead=false checkout "$WOLFSSL_TAG"
git add .gitmodules "$DIR"
echo
echo "wolfSSL $WOLFSSL_TAG checked out in $DIR and staged."
echo "Build and run all tests, then:  git commit -m \"Pin wolfSSL $WOLFSSL_TAG\""
