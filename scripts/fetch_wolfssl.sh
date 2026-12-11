#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Add wolfSSL as a git submodule at third_party/wolfssl, pinned to a release.
# Run once after cloning Win9XTLS (or `git submodule update --init` if the
# submodule entry is already committed).
#
#   scripts/fetch_wolfssl.sh            # pinned default
#   WOLFSSL_TAG=v5.9.4-stable scripts/fetch_wolfssl.sh
set -eu
TAG=${WOLFSSL_TAG:-v5.9.4-stable}
URL=https://github.com/wolfSSL/wolfssl.git
DIR=third_party/wolfssl

cd "$(dirname "$0")/.."

if [ -f "$DIR/wolfssl/ssl.h" ]; then
  echo "wolfSSL already present in $DIR ($(git -C "$DIR" describe --tags 2>/dev/null || echo unknown))"
  exit 0
fi

if git config -f .gitmodules --get "submodule.$DIR.url" >/dev/null 2>&1; then
  git submodule update --init --depth 1 "$DIR"
else
  git submodule add --depth 1 "$URL" "$DIR"
fi
git -C "$DIR" fetch --depth 1 origin "refs/tags/$TAG:refs/tags/$TAG"
git -C "$DIR" -c advice.detachedHead=false checkout "$TAG"
git add .gitmodules "$DIR"
echo
echo "wolfSSL $TAG checked out in $DIR."
echo "Commit it with:  git commit -m \"Pin wolfSSL $TAG\""
