#!/bin/sh
# Compiles both the earlier source-verified guest closure and this experiment.
set -eu
umask 077
test "$(id -u)" != 0 && test "$(uname -s)" = Linux && test "$(uname -m)" = x86_64
if test "$#" != 2 && test "$#" != 5; then echo "usage: build.sh PUBLIC_029 NEW_OUTPUT [X86_INDEX ARM_INDEX DEBS]" >&2;exit 2;fi
d=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
base=$(realpath -- "$1"); out=$(realpath -m -- "$2"); test ! -e "$out" && test ! -L "$2";shift 2
readsrc=$(realpath -- "$d/../smart-http-readonly");ff=$(realpath -- "$d/../smart-http-ff-push")
case "$out/" in "$base/"*|"$(dirname "$d")/"*) exit 2;; esac
: "${RATTLE_HOME:?Select pinned Rattle}" "${RV_RUST_HOME:?Select pinned Rust}"
RV_RUST_HOME=$(realpath -- "$RV_RUST_HOME"); export RV_RUST_HOME
for pair in "$readsrc|e11878afb193e87ee5c426b0386d1fd144e8f0a766ce6e3b6eeefefcf4f8f756" "$ff|1826ffe0d48e856c31e9003b23290019d5b5399bb622bd33b70aea4bbc1d3935"; do
 src=${pair%|*};pin=${pair##*|};(cd "$src" && printf '%s  SOURCE-FILES.sha256\n' "$pin" |sha256sum --check --status && sha256sum --strict --check --status SOURCE-FILES.sha256)
done
(cd "$d" && sha256sum --strict --check --status SOURCE-FILES.sha256)
cmp -s -- "$d/auth_witness.rs" "$readsrc/auth_witness.rs"
mkdir -m 0700 "$out"
"$ff/scripts/build.sh" "$base" "$readsrc" "$out/ff" "$@"
g="$out/ff/guests";(cd "$g" && sha256sum --strict -c ../INPUT-ELF.sha256)
pin=$(sha256sum "$g/rv-core.x86_64.verified");pin=${pin%% *}
t=$(mktemp -d);trap 'rm -rf -- "$t"' EXIT;trap 'exit 1' HUP INT TERM
mkdir -p "$t/cargo" "$out/qa"
sdk="$out/ff/read/arm"
compile(){
 sql=$1;lib=$2;suffix=$3;adir=$4;shift 4
 for pkg in host rv-native-reusable-writer;do
  flags=
  if test "$pkg" = rv-native-reusable-writer;then flags='--features qa-hooks';fi
  env -i PATH=/usr/bin:/bin LC_ALL=C HOME="$t" CARGO_HOME="$t/cargo" CARGO_NET_OFFLINE=true \
  RUSTC="$RV_RUST_HOME/bin/rustc" RV_REBUILT_GUEST_DIRECTORY="$g" RV_REBUILT_CORE_SHA256="$pin" \
  RV_SQLITE_LIB="$sql" RV_OPENSSL_CRYPTO_LIB="$lib" CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$sdk/ld-cross" \
  RUSTFLAGS="--remap-path-prefix=$d=/rattle-reusable" "$RV_RUST_HOME/bin/cargo" build --offline --locked \
  --release --no-default-features $flags --manifest-path "$d/$pkg/Cargo.toml" --target-dir "$t/$pkg" "$@"
 done
 install -m 0500 "$t/host/${adir}release/rattle-smart-reusable-fixture-host" "$out/host$suffix"
 install -m 0500 "$t/rv-native-reusable-writer/${adir}release/rv-native-reusable-writer" "$out/qa/cli$suffix"
}
s=$(realpath -- "$(cc -print-file-name=libsqlite3.so.0)");c=$(realpath -- "$(cc -print-file-name=libcrypto.so.3)")
compile "$s" "$c" '' ''
if test "$#" = 3;then libs="$sdk/sysroot/usr/lib/aarch64-linux-gnu"; compile "$libs/libsqlite3.so.0" "$libs/libcrypto.so.3" -aarch64 aarch64-unknown-linux-gnu/ --target aarch64-unknown-linux-gnu
 env -i PATH=/usr/bin:/bin HOME="$t" RV_QA_OUTER="$sdk/qemu/qemu-aarch64" RV_QA_ARM_EMULATOR="$sdk/qemu/qemu-x86_64" "$RV_RUST_HOME/bin/rustc" --edition=2021 -O "$d/qa/nested_policy.rs" -o "$out/qa/smart-nested-policy"
fi
(cd "$g" && sha256sum --strict --check --status ../INPUT-ELF.sha256)
