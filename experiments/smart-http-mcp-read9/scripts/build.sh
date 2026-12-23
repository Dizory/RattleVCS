#!/bin/sh
# Source-only, unprivileged, local toolchain. No live DB or source-tree writes.
set -eu
umask 077
test "$(id -u)" != 0 && test "$(uname -s)" = Linux && test "$(uname -m)" = x86_64
if [ "$#" -ne 2 ]; then echo "usage: $0 EXACT_PUBLIC_029_SOURCE NEW_BUILD_DIRECTORY" >&2; exit 2; fi
d=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
public=$(realpath -- "$d/../..");base=$(realpath -- "$1");out=$(realpath -m -- "$2")
test ! -e "$out" && test ! -L "$2"
case "$out/" in "$public/"*|"$base/"*) exit 2;; esac
: "$RATTLE_HOME" "$RV_RATTLE_ARCHIVE"
RATTLE_HOME=$(realpath -- "$RATTLE_HOME");export RATTLE_HOME
rest="$public/experiments/native-agent-read";common="$public/experiments/native-host"
(cd "$d" && sha256sum --strict --check --status SOURCE-FILES.sha256)
(cd "$rest" &&
 echo '49eb9345091b85a2a56b20baabee521afbba9943e13ccce7525ad33616906901  SOURCE-FILES.sha256' | sha256sum --strict -c - &&
 sha256sum --strict --check --status SOURCE-FILES.sha256)
(cd "$common" &&
 echo '31636dba82a283177269c26598c0e1da0d5a92211f511717eabd5818eec306da  SOURCE-FILES.sha256' | sha256sum --strict -c - &&
 sha256sum --strict --check --status SOURCE-FILES.sha256)
python3 -B "$common/scripts/verify_public029.py" "$base"
test "$(sha256sum < "$RV_RATTLE_ARCHIVE" | cut -d' ' -f1)" = 71fce15c5c67b74e81a5236d9e5d1a3018adb6ad7244cd82bafa6cd810b3d78f
(cd "$RATTLE_HOME" &&
 echo '2fca13862308af29da7403563449af779faec383fdfec92e26cd302d97b0baac  SHA256SUMS' | sha256sum -c - &&
 sha256sum --strict --check --status SHA256SUMS)
sqlite=$(printenv RV_NATIVE_SQLITE || cc -print-file-name=libsqlite3.so.0)
sqlite=$(realpath -- "$sqlite")
LC_ALL=C readelf -h "$sqlite" | grep -F 'Advanced Micro Devices X86-64' >/dev/null
LC_ALL=C readelf -d "$sqlite" | grep '(SONAME)' | grep -F '[libsqlite3.so.0]' >/dev/null
stage=$(mktemp -d);trap 'rm -rf -- "$stage"' EXIT;trap 'exit 1' HUP INT TERM
mkdir -m0700 "$out" "$stage/native"
cp -- "$d/native/"*.rs "$stage/native/"
for n in issue named_refs printable storage;do cp -- "$rest/native/$n.rs" "$stage/native/";done
for n in oid refs packed_refs graph_links zlib;do cp -- "$base/core-source-v07/$n.rs" "$stage/native/";done
cp -- "$common/branch/core-source/branch_policy.rs" "$stage/native/"
(cd "$stage" && sha256sum --strict --check "$d/RATTLE-CLOSURE.sha256" &&
 test "$(find native -type f | wc -l)" -eq 15 && test -z "$(find native -type l -print -quit)")
cp -- "$d/build-fixture.sh" "$stage/"
env -i PATH=/usr/bin:/bin HOME="$stage" LC_ALL=C RATTLE_HOME="$RATTLE_HOME" RV_SQLITE_LIB="$sqlite" \
  bash "$stage/build-fixture.sh" "$out/rv-mcp-read9-fixture"
(cd "$out" && sha256sum rv-mcp-read9-fixture > FIXTURE-BUILD.sha256)
env -i PATH=/usr/bin:/bin HOME="$stage" LC_ALL=C RATTLE_HOME="$RATTLE_HOME" \
  sh "$base/scripts/build-native.sh" "$out/reference-guests"
(cd "$out/reference-guests" && sha256sum --strict --check NATIVE-BUILD.sha256)
