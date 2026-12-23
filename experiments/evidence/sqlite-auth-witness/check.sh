#!/bin/sh
# MIT. Never run against a pre-fix host or personal data. Linux x86 with system SQLite.
set -eu
[ "$#" -eq 1 ]; here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd); target=$(realpath -- "$1")
# Integration requires the full source and its independently materialized include_bytes! assets.
grep -Eq 'statx|authentication_path_witness|stat_metadata_nofollow|fstatat|auth_witness' "$target" || { echo 'corrected metadata-only host input required' >&2;exit 2;}
build=$(mktemp -d);trap 'rm -rf -- "$build"' EXIT
sqlite=${RV_SQLITE_LIB:-/lib/x86_64-linux-gnu/libsqlite3.so.0}; [ -f "$sqlite" ]; ln -s -- "$(realpath -- "$sqlite")" "$build/libsqlite3.so"
RATTLE_VALIDATED_LINUX_RS="$target" "${RUSTC:-rustc}" --edition=2021 -L "native=$build" -O "$here/positive.rs" -o "$build/positive"
python3 -B "$here/accept.py" "$build/positive"
