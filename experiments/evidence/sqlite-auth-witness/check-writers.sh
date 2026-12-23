#!/bin/sh
# SPDX-License-Identifier: MIT
# Test the three real writer authorizers against a concurrent SQLite process.
set -eu
test "$#" = 2
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
xp=$(realpath -- "$here/../..")
base=$(realpath -- "$1")
named=$(realpath -- "$2")
read="$xp/smart-http-readonly"
ff="$xp/smart-http-ff-push"
nr="$xp/smart-http-named-ff"
rv="$xp/smart-http-reusable-ff"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
for d in "$read" "$ff" "$nr" "$rv"; do (cd "$d" && sha256sum --strict --check --status SOURCE-FILES.sha256); done
python3 -B "$read/scripts/verify_public029.py" "$base"
(cd "$named/runtime" && sha256sum --strict --check --status "$nr/SOURCE-RESULT.sha256")
export RV_REBUILT_GUEST_DIRECTORY="$named/ff/guests"
(cd "$RV_REBUILT_GUEST_DIRECTORY" && sha256sum --strict --check --status ../INPUT-ELF.sha256)
export RV_REBUILT_CORE_SHA256="$(sha256sum "$RV_REBUILT_GUEST_DIRECTORY/rv-core.x86_64.verified" | cut -f1 -d' ')"
RV_SQLITE_LIB=$(realpath -- "${RV_SQLITE_LIB:-$(cc -print-file-name=libsqlite3.so.0)}")
RV_OPENSSL_CRYPTO_LIB=$(realpath -- "${RV_OPENSSL_CRYPTO_LIB:-$(cc -print-file-name=libcrypto.so.3)}")
export RV_SQLITE_LIB RV_OPENSSL_CRYPTO_LIB
install -m 0600 -- "$ff/auth_witness.rs" "$tmp/auth_witness.rs"
cp -R -- "$ff/writer" "$tmp/writer"
install -m 0600 -- "$read/pat/src/schema6-public029.sql" "$tmp/writer/src/schema6-public029.sql"
python3 -B "$here/positive.py" "$base" "$RV_REBUILT_GUEST_DIRECTORY/rv-forge-write-policy.x86_64.verified" \
 "$tmp/writer" "$rv/rv-native-reusable-writer" "$named/runtime/rv-native-reusable-branches"
