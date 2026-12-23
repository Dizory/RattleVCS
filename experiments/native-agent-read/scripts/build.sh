#!/bin/sh
# Whole-program Rattle x86-64 HTTP fixture, with system SQLite and OpenSSL FFI.
set -eu
umask 077
test "$(id -u)" != 0 && test "$(uname -s)" = Linux && test "$(uname -m)" = x86_64
if [ "$#" -ne 3 ]; then echo "usage: $0 EXACT_PUBLIC_029_SOURCE NATIVE_HOST_LAB_SOURCE NEW_BUILD_DIRECTORY" >&2; exit 2; fi
lab=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
base=$(realpath -- "$1"); common=$(realpath -- "$2"); out=$(realpath -m -- "$3")
test ! -e "$out" && test ! -L "$3"
case "$out/" in "$lab/"*|"$base/"*|"$common/"*) echo "Use a standalone build directory." >&2; exit 2;; esac
: "${RATTLE_HOME:?Set the pinned local compiler distribution}"
: "${RV_RATTLE_ARCHIVE:?Set the exact verified local compiler archive}"
RATTLE_HOME=$(realpath -- "$RATTLE_HOME")
export RATTLE_HOME
(cd "$lab" && sha256sum --strict --check --status SOURCE-FILES.sha256)
(cd "$common" &&
 echo '31636dba82a283177269c26598c0e1da0d5a92211f511717eabd5818eec306da  SOURCE-FILES.sha256' | sha256sum --strict -c - &&
 sha256sum --strict --check --status SOURCE-FILES.sha256 &&
 test "$(find . -type f | wc -l)" -eq 33 &&
 test -z "$(find . -type l -print -quit)")
python3 -B "$common/scripts/verify_public029.py" "$base"
test "$(sha256sum < "$RV_RATTLE_ARCHIVE" | cut -d' ' -f1)" = 71fce15c5c67b74e81a5236d9e5d1a3018adb6ad7244cd82bafa6cd810b3d78f
(cd "$RATTLE_HOME" &&
 echo '2fca13862308af29da7403563449af779faec383fdfec92e26cd302d97b0baac  SHA256SUMS' | sha256sum --strict -c - &&
 sha256sum --strict --check --status SHA256SUMS)
native_lib() {
 test -f "$1"; p=$(realpath -- "$1")
 LC_ALL=C readelf -h "$p" | grep -F 'Advanced Micro Devices X86-64' >/dev/null
 LC_ALL=C readelf -d "$p" | grep '(SONAME)' | grep -F "[$2]" >/dev/null
 printf '%s\n' "$p"
}
RV_SQLITE_LIB=$(native_lib "${RV_NATIVE_SQLITE:-$(cc -print-file-name=libsqlite3.so.0)}" libsqlite3.so.0)
RV_CRYPTO_LIB=$(native_lib "${RV_NATIVE_CRYPTO:-$(cc -print-file-name=libcrypto.so.3)}" libcrypto.so.3)
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 1' HUP INT TERM
mkdir -m 0700 -- "$out" "$stage/native"
cp -- "$lab/native/"*.rs "$stage/native/"
for n in oid refs packed_refs graph_links zlib; do cp -- "$base/core-source-v07/$n.rs" "$stage/native/"; done
cp -- "$common/branch/core-source/branch_policy.rs" "$stage/native/"
(cd "$stage" && sha256sum --strict --check "$lab/RATTLE-CLOSURE.sha256" && test "$(find native -type f | wc -l)" -eq 12)
cp -- "$lab/compile-fixture.sh" "$stage/"
env -i PATH=/usr/bin:/bin HOME="$stage" RATTLE_HOME="$RATTLE_HOME" RV_SQLITE_LIB="$RV_SQLITE_LIB" RV_CRYPTO_LIB="$RV_CRYPTO_LIB" \
 bash "$stage/compile-fixture.sh" "$out/rv-agent-read-fixture"
(cd "$out" && sha256sum rv-agent-read-fixture > FIXTURE-BUILD.sha256)
env -i PATH=/usr/bin:/bin HOME="$stage" RATTLE_HOME="$RATTLE_HOME" \
 sh "$base/scripts/build-native.sh" "$out/reference-guests"
(cd "$out/reference-guests" && sha256sum --strict --check NATIVE-BUILD.sha256)
echo "Exact source rebuilt; generated ELF and QA dependencies remain private."
