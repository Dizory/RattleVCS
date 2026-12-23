#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# Set RATTLE_HOME to the externally verified compiler distribution.
test -n "$RATTLE_HOME"
RATTLE_HOME=$(CDPATH= cd -- "$RATTLE_HOME" && pwd)
export RATTLE_HOME
if [ "$#" -ne 1 ] || [ "$(uname -s)" != Linux ] || [ "$(uname -m)" != x86_64 ]; then
    echo "usage on x86-64 Linux: $0 NEW_OUTPUT_FILE" >&2; exit 2
fi
[ "$(cat "$RATTLE_HOME/UPSTREAM_COMMIT")" = 3237c1496bb7566637d2bacf51c67d8c984d4e56 ]
(cd "$RATTLE_HOME" && printf '%s\n' \
 'f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0  bin/rattle' \
 '894c67342d0736805b0720beb747e27a06b678e7fa60569d4b3e4a82b6f83930  bin/rattle-run' | sha256sum -c -)
target=$1
[ ! -e "$target" ] && [ ! -L "$target" ]
stage=$(mktemp -d "$(dirname -- "$target")/.receive-build.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
XDG_CACHE_HOME="$stage/cache"
export XDG_CACHE_HOME
"$RATTLE_HOME/bin/rattle-run" --release --threads 2 --name receive_plan --build-only \
    -o "$stage/rv-receive-plan" "$root/receive_plan.rs"
chmod 0555 "$stage/rv-receive-plan"
ln -T -- "$stage/rv-receive-plan" "$target"
