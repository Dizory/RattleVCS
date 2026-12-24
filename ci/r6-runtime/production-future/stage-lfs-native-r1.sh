#!/bin/bash
# SPDX-License-Identifier: MIT
# Official historical stock client, testing only, no install or Git config changes.
set -euo pipefail
test "$#" = 1
case "$(uname -m)" in
  x86_64) arch=amd64; archive_sha=2138d2e405a12f1a088272e06790b76699b79cb90d0317b77aafaf35de908d76; machine='Advanced Micro Devices X86-64';;
  aarch64) arch=arm64; archive_sha=1c2720ff53528fbe769633d448d830aa7b682141e3c4f6a9f26b9cf3b2548d0a; machine='AArch64';;
  *) exit 2;;
esac
# Source: https://github.com/git-lfs/git-lfs/releases/tag/v3.6.1
# Exact release archive SHA-256 table, architecture-specific native binary.
out="$1"
case "$out" in /*) ;; *) exit 2 ;; esac
umask 077
mkdir -m700 "$out"
url=https://github.com/git-lfs/git-lfs/releases/download/v3.6.1/git-lfs-linux-${arch}-v3.6.1.tar.gz
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 10 --max-time 60 --retry 1 --max-filesize 33554432 "$url" -o "$out/lfs.tar.gz"
printf '%s  %s\n' "$archive_sha" "$out/lfs.tar.gz" | sha256sum --strict -c -
member="$(tar -tzf "$out/lfs.tar.gz" | grep -Ex '(\./)?git-lfs-3\.6\.1/git-lfs')"
test "$(wc -l <<<"$member")" = 1
tar -xOzf "$out/lfs.tar.gz" "$member" > "$out/git-lfs"
chmod 555 "$out/git-lfs"
test "$(LC_ALL=C readelf -hW "$out/git-lfs" | sed -n 's/^ *Machine: *//p')" = "$machine"
test "$("$out/git-lfs" version | cut -d' ' -f1)" = git-lfs/3.6.1
sha256sum "$out/git-lfs"
