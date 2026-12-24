#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
# Usage: exact source already checked + independent peer overlay; binaries from same tree.
source_dir="$(realpath "$1")"
bins="$(realpath "$2")"
here="$(cd "$(dirname "$0")" && pwd)"
t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT
# Stand-alone proof for exact overlay peer route check, not browser/owner HTTP.
rustc +1.85.1 --edition=2021 --test "$source_dir/browser/src/owned_fd.rs" -C debuginfo=0 -o "$t/peer"
"$t/peer" --list | grep -q 'peer_read_is_closed'
"$t/peer" tests::peer_read_is_closed --exact --nocapture || exit 1
# Compile isolated QA-only source against unchanged R6-native sender modules.
mkdir -p "$t/probe/src" "$t/probe/examples"
cp "$source_dir/owner/live-webhook/src/"{transport,signature}.rs "$t/probe/src/"
cp "$here/signed-probe-r3.rs" "$t/probe/examples/"
rustc +1.85.1 --edition=2021 "$t/probe/examples/signed-probe-r3.rs" -C debuginfo=0 -o "$t/probe-native"
# Never weaken fixture namespace guards; if runner denies namespace creation, the lane fails explicitly.
timeout --kill-after=5s 70s unshare --user --map-user="$(id -u)" --map-group="$(id -g)" --keep-caps --mount --net --pid --fork --kill-child=SIGKILL --mount-proc --propagation private python3 -B "$here/loopback-only.py" "$here/transport-receiver-r3.py" "$t/probe-native" "$bins/rv-local-wake-receiver" "$bins/rv-harness-receipt"
