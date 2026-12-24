#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Official public SQLite amalgamation, build into a NEW disposable directory.
# No install / sudo / host library replacement.
set -euo pipefail
test "$#" = 1
out="$1"
case "$out" in /*) ;; *) echo "absolute new output directory required" >&2; exit 2;; esac
umask 077
mkdir -m700 "$out"
url=https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip
curl --fail --silent --show-error --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 60 --retry 1 --max-filesize 8388608 "$url" -o "$out/amalgamation.zip"
archive_sha=d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214
source_sha=0ec0baba5c3f7d2a1b50193495f90d4336bf218d7d10ee29af0c7dedf16d3156
printf '%s\n' "$archive_sha" > "$out/official-archive.sha3-256"
test "$(openssl dgst -sha3-256 -r "$out/amalgamation.zip" | awk '{print $1}')" = "$archive_sha"
# Extract only the verified member. No archive-controlled paths or executable scripts.
unzip -p "$out/amalgamation.zip" sqlite-amalgamation-3550000/sqlite3.c > "$out/sqlite3.c"
test "$(openssl dgst -sha3-256 -r "$out/sqlite3.c" | awk '{print $1}')" = "$source_sha"
printf '%s\n' "$source_sha" > "$out/official-sqlite3-c.sha3-256"
grep -Fq '2026-12-07 14:18:39 c63252be05c68d554991a6c822b67595ea358916c16f2c27d1c611000e56a985' "$out/sqlite3.c"
cc_bin="${CC:-cc}"
# Preserve SQLite's normal API/extension ABI (the standard Python oracle
# also links this library). JSON is built-in; features match normal SQLite.
timeout 180s "$cc_bin" -O2 -fPIC -shared \
  -DSQLITE_THREADSAFE=1 -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_FTS5 \
  -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_UNLOCK_NOTIFY \
  -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_EXPLAIN_COMMENTS \
  -Wl,-soname,libsqlite3.so.0 -Wl,-z,relro,-z,now \
  "$out/sqlite3.c" -ldl -lpthread -lm -o "$out/libsqlite3.so.0"
chmod 555 "$out/libsqlite3.so.0"
ln -s libsqlite3.so.0 "$out/libsqlite3.so"
readelf -h "$out/libsqlite3.so.0"
readelf -d "$out/libsqlite3.so.0" | grep -q 'Library soname: \[libsqlite3.so.0\]'
# Compare ABI architecture on native builds. Cross-link must not be reported
# as native execution; standalone private wrapper checks exact loaded id.
case "$("$cc_bin" -dumpmachine)" in
  x86_64*) readelf -h "$out/libsqlite3.so.0" | grep -q 'Advanced Micro Devices X86-64' ;;
  aarch64*) readelf -h "$out/libsqlite3.so.0" | grep -q 'AArch64' ;;
  *) echo "Unsupported compiler architecture" >&2; exit 2 ;;
esac
cat > "$out/LICENSE.sqlite.txt" <<'EOF'
SQLite 3.55.0 is dedicated to the public domain by its authors.
Official copyright and license: https://www.sqlite.org/copyright.html
Official source: https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip
Release/source hash: https://www.sqlite.org/releaselog/3_55_0.html
Source zip SHA3-256: d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214
Amalgamation sqlite3.c SHA3-256: 0ec0baba5c3f7d2a1b50193495f90d4336bf218d7d10ee29af0c7dedf16d3156
EOF
(cd "$out"; sha256sum libsqlite3.so.0 > libsqlite3.so.0.sha256)
cat "$out/libsqlite3.so.0.sha256"
