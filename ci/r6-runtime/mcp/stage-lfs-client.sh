#!/bin/bash
# SPDX-License-Identifier: MIT
# Official historical stock client, testing only, no install or Git config changes.
set -euo pipefail
test "$#" = 1
test "$(uname -m)" = x86_64
out="$1"
case "$out" in /*) ;; *) exit 2 ;; esac
umask 077
mkdir -m700 "$out"
url=https://github.com/git-lfs/git-lfs/releases/download/v3.6.1/git-lfs-linux-amd64-v3.6.1.tar.gz
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 10 --max-time 60 --retry 1 --max-filesize 33554432 "$url" -o "$out/lfs.tar.gz"
printf '%s  %s\n' 2138d2e405a12f1a088272e06790b76699b79cb90d0317b77aafaf35de908d76 "$out/lfs.tar.gz" | sha256sum --strict -c -
member="$(tar -tzf "$out/lfs.tar.gz" | grep -Ex '(\./)?git-lfs-3\.6\.1/git-lfs')"
test "$(wc -l <<<"$member")" = 1
tar -xOzf "$out/lfs.tar.gz" "$member" > "$out/git-lfs"
chmod 555 "$out/git-lfs"
test "$("$out/git-lfs" version | cut -d' ' -f1)" = git-lfs/3.6.1
sha256sum "$out/git-lfs"
