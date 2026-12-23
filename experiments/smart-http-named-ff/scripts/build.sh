#!/bin/sh
# Build in new private directories, not in the public source checkout.
set -eu
umask 077
test "$(id -u)" != 0 && test "$(uname -s)" = Linux && test "$(uname -m)" = x86_64
if test "$#" != 2 && test "$#" != 5; then echo "usage: build.sh PUBLIC_029 NEW_OUTPUT [X86_INDEX ARM_INDEX DEBS]" >&2;exit 2;fi
d=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
pub=$(realpath -- "$d/../..")
base=$(realpath -- "$1");out=$(realpath -m -- "$2");test ! -e "$out" && test ! -L "$2";shift 2
case "$out/" in "$base/"*|"$pub/"*) exit 2;; esac
: "$RATTLE_HOME" "$RV_RUST_HOME"
RATTLE_HOME=$(realpath -- "$RATTLE_HOME");RV_RUST_HOME=$(realpath -- "$RV_RUST_HOME")
export RATTLE_HOME RV_RUST_HOME
test "$("$RV_RUST_HOME/bin/rustc" --version)" = "rustc 1.85.1 (4eb161250 2025-03-15)"
(cd "$d";sha256sum --strict --check --status SOURCE-FILES.sha256)
dep="$pub/experiments/smart-http-reusable-ff"
(cd "$dep";printf '%s  SOURCE-FILES.sha256\n' 74587b575166270ef20e7e085ab0931b969ac68b50e34dac048aa5a6c2a45382 |sha256sum --check --status;sha256sum --strict --check --status SOURCE-FILES.sha256)
branch="$pub/experiments/native-host/branch/core-source/branch_policy.rs"
printf '%s  %s\n' 8e4a38caeebbe230f3f288142cd8f1634350e2fe5d8e5c2209a2f6ba6f836b57 "$branch" |sha256sum --check --status
readsrc="$pub/experiments/smart-http-readonly";ff="$pub/experiments/smart-http-ff-push"
python3 -B "$readsrc/scripts/verify_public029.py" "$base"
mkdir -m0700 "$out"
python3 -B "$d/scripts/materialize.py" "$out/runtime"
# Reuse the earlier verified guest closure; it verifies the Rattle toolchain
# and reads only the signed local Debian cache when ARM inputs are supplied.
"$ff/scripts/build.sh" "$base" "$readsrc" "$out/ff" "$@"
g="$out/guests";mkdir -m0700 "$g" "$out/qa"
(cd "$out/ff/guests";sha256sum --strict --check --status ../INPUT-ELF.sha256)
for leaf in rv-core.x86_64 rv-forge-pat-policy.x86_64 rv-forge-check-pat.x86_64 rv-indexpack.x86_64 rv-pack.x86_64; do
 install -m0500 "$out/ff/guests/$leaf.verified" "$g/$leaf.verified"
done
if test "$#" = 3;then install -m0500 "$out/ff/guests/rv-forge-check-pat.aarch64.verified" "$g/";fi
t=$(mktemp -d);trap 'rm -rf -- "$t"' EXIT;trap 'exit 1' HUP INT TERM
mkdir -p "$t/cargo" "$t/src" "$t/cache"
cp -- "$branch" "$d/native/named_refs.rs" "$t/src/"
compile_guest(){
 name=$1;source=$2;receipt=$3
 env -i PATH=/usr/bin:/bin HOME="$t" LC_ALL=C XDG_CACHE_HOME="$t/cache" RATTLE_HOME="$RATTLE_HOME" \
    "$RATTLE_HOME/bin/rattle-run" --release --build-only --threads 2 --name "$name" -o "$t/$receipt" "$source"
 install -m0500 "$t/$receipt" "$g/$receipt"
}
compile_guest named_refs "$t/src/named_refs.rs" rv-named-refs.x86_64.verified
compile_guest branch_policy "$t/src/branch_policy.rs" rv-branch-policy.x86_64.verified
compile_guest git_write_policy "$out/runtime/guest-src/git_write_policy.rs" rv-forge-write-policy.x86_64.verified
(cd "$g";sha256sum *.verified) > "$out/INPUT-ELF.sha256"
pin=$(sha256sum "$g/rv-core.x86_64.verified"|cut -d' ' -f1);sdk="$out/ff/read/arm"
compile(){
 sql=$1;lib=$2;suffix=$3;subdir=$4;shift 4
 for pkg in host rv-native-reusable-branches; do
  flags=''
  if test "$pkg" = rv-native-reusable-branches;then flags='--features qa-hooks';fi
  env -i PATH=/usr/bin:/bin LC_ALL=C HOME="$t" CARGO_HOME="$t/cargo" CARGO_NET_OFFLINE=true \
   RUSTC="$RV_RUST_HOME/bin/rustc" RV_REBUILT_GUEST_DIRECTORY="$g" RV_REBUILT_CORE_SHA256="$pin" \
   RV_SQLITE_LIB="$sql" RV_OPENSSL_CRYPTO_LIB="$lib" CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$sdk/ld-cross" \
   RUSTFLAGS="--remap-path-prefix=$out/runtime=/rattle-named-ff" "$RV_RUST_HOME/bin/cargo" build --offline --locked \
   --release --no-default-features $flags --manifest-path "$out/runtime/$pkg/Cargo.toml" --target-dir "$t/$pkg" "$@"
 done
 install -m0500 "$t/host/$subdir"release/rattle-smart-named-ff-fixture-host "$out/host$suffix"
 install -m0500 "$t/rv-native-reusable-branches/$subdir"release/rv-native-reusable-branches "$out/qa/cli$suffix"
}
s=$(realpath -- "$(cc -print-file-name=libsqlite3.so.0)")
c=$(realpath -- "$(cc -print-file-name=libcrypto.so.3)")
compile "$s" "$c" '' ''
if test "$#" = 3;then
 libs="$sdk/sysroot/usr/lib/aarch64-linux-gnu"
 compile "$libs/libsqlite3.so.0" "$libs/libcrypto.so.3" -aarch64 aarch64-unknown-linux-gnu/ --target aarch64-unknown-linux-gnu
 env -i PATH=/usr/bin:/bin HOME="$t" RV_QA_OUTER="$sdk/qemu/qemu-aarch64" RV_QA_ARM_EMULATOR="$sdk/qemu/qemu-x86_64" \
   "$RV_RUST_HOME/bin/rustc" --edition=2021 -O "$d/qa/nested_policy.rs" -o "$out/qa/nested-policy"
fi
cp -- "$out/runtime/qa/push_cases.py" "$out/qa/"
(cd "$g";sha256sum --strict --check --status ../INPUT-ELF.sha256)
