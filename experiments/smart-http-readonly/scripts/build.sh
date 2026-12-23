#!/bin/sh
# Unprivileged, offline and source-only. Only the output tree receives built files.
set -eu
umask 077
test "$(id -u)" != 0
test "$(uname -s)" = Linux && test "$(uname -m)" = x86_64
if [ "$#" -ne 2 ] && [ "$#" -ne 5 ]; then
  echo "usage: $0 EXACT_DETACHED_PUBLIC_029_SOURCE NEW_OUT [AMD64_INDEX ARM64_INDEX DEB_FILES]" >&2; exit 2
fi
lab=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
base=$(realpath -- "$1")
out=$(realpath -m -- "$2")
test ! -e "$out" && test ! -L "$2"
case "$out/" in "$base/"*|"$lab/"*) echo "Build outside source checkouts." >&2; exit 2;; esac
: "${RATTLE_HOME:?Set the local compiler distribution path}"
: "${RV_RATTLE_ARCHIVE:?Set the pinned local compiler archive path}"
: "${RV_RUST_HOME:?Set the installed Rust 1.85.1 path}"
: "${RV_RUST_DIST:?Set the pinned official local Rust archives directory}"
RATTLE_HOME=$(realpath -- "$RATTLE_HOME")
RV_RUST_HOME=$(realpath -- "$RV_RUST_HOME")
RV_RUST_DIST=$(realpath -- "$RV_RUST_DIST")
export RATTLE_HOME RV_RUST_HOME RV_RUST_DIST
(cd "$lab" && sha256sum --strict --check --status SOURCE-FILES.sha256)
python3 -B "$lab/scripts/verify_public029.py" "$base"
test "$(sha256sum < "$RV_RATTLE_ARCHIVE" | cut -d' ' -f1)" = 71fce15c5c67b74e81a5236d9e5d1a3018adb6ad7244cd82bafa6cd810b3d78f
(cd "$RATTLE_HOME" &&
 echo '2fca13862308af29da7403563449af779faec383fdfec92e26cd302d97b0baac  SHA256SUMS' | sha256sum -c - &&
 sha256sum --strict --check --status SHA256SUMS)
arm=0
if [ "$#" = 5 ]; then arm=1; fi
if [ "$arm" = 1 ]; then
 python3 -B "$lab/scripts/verify_rust_inputs.py" "$RV_RUST_DIST" "$RV_RUST_HOME" --arm64
else
 python3 -B "$lab/scripts/verify_rust_inputs.py" "$RV_RUST_DIST" "$RV_RUST_HOME"
fi
mkdir -- "$out"
if [ "$arm" = 1 ]; then
 python3 -B "$lab/scripts/prepare_arm.py" "$3" "$4" "$5" "$out/arm"
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/host" "$work/pat" "$work/cargo-home"
cp -R -- "$lab/host/." "$work/host/"
cp -R -- "$lab/pat/." "$work/pat/"
install -m 0600 -- "$lab/auth_witness.rs" "$work/auth_witness.rs"
mkdir "$out/guests"
env -i PATH=/usr/bin:/bin RATTLE_HOME="$RATTLE_HOME" HOME="$work" \
 sh "$base/scripts/build-native.sh" "$out/core"
(cd "$out/core" && sha256sum --strict --check NATIVE-BUILD.sha256)
install -m 0500 "$out/core/rv-core" "$out/guests/rv-core"
env -i PATH=/usr/bin:/bin RATTLE_HOME="$RATTLE_HOME" HOME="$work" \
 sh "$lab/wire/build.sh" "$out/guests/rv-upload-read"
env -i PATH=/usr/bin:/bin RATTLE_HOME="$RATTLE_HOME" HOME="$work" \
 sh "$lab/pat/build-policy.sh" "$out/guests/rv-forge-pat-policy"
X86_AUTH="$out/guests/rv-forge-check-pat"
ARM_AUTH="$out/guests/rv-forge-check-pat-aarch64"
rust() {
 native_sql="$1"; native_crypto="$2"; shift 2
 if [ -n "$native_sql" ]; then set -- RV_SQLITE_LIB="$native_sql" RV_OPENSSL_CRYPTO_LIB="$native_crypto" "$@"; fi
 env -i PATH=/usr/bin:/bin LC_ALL=C HOME="$work" RUSTC="$RV_RUST_HOME/bin/rustc" \
  RUSTDOC="$RV_RUST_HOME/bin/rustdoc" CARGO_HOME="$work/cargo-home" CARGO_NET_OFFLINE=true \
  CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$work=/rattlevcs-smart-lab" \
  CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$out/arm/ld-cross" \
  CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$RV_RUST_HOME/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" \
  RV_CORE_ELF="$out/guests/rv-core" RV_WIRE_ELF="$out/guests/rv-upload-read" \
  RV_POLICY_ELF="$out/guests/rv-forge-pat-policy" RV_X86_AUTH_ELF="$X86_AUTH" RV_ARM_AUTH_ELF="$ARM_AUTH" \
  "$@"
}
native_so() {
 selected=$1; soname=$2
 test -f "$selected"
 selected=$(realpath -- "$selected")
 LC_ALL=C readelf -h "$selected" | grep -F 'Advanced Micro Devices X86-64' >/dev/null
 LC_ALL=C readelf -d "$selected" | grep '(SONAME)' | grep -F "[$soname]" >/dev/null
 printf '%s\n' "$selected"
}
native_sql=$(native_so "${RV_NATIVE_SQLITE:-$(cc -print-file-name=libsqlite3.so.0)}" libsqlite3.so.0)
native_crypto=$(native_so "${RV_NATIVE_CRYPTO:-$(cc -print-file-name=libcrypto.so.3)}" libcrypto.so.3)

cd "$work"
rust "$native_sql" "$native_crypto" "$RV_RUST_HOME/bin/cargo" build --offline --locked --release --manifest-path "$work/pat/Cargo.toml" --target-dir "$work/acl-target"
install -m 0500 "$work/acl-target/release/rv-forge-check-pat" "$X86_AUTH"
if [ "$arm" = 1 ]; then
 rust "" "" "$RV_RUST_HOME/bin/cargo" build --offline --locked --release --target aarch64-unknown-linux-gnu \
  --manifest-path "$work/pat/Cargo.toml" --target-dir "$work/acl-target"
 install -m 0500 "$work/acl-target/aarch64-unknown-linux-gnu/release/rv-forge-check-pat" "$ARM_AUTH"
 # This executable is local QA only; never embedded in the server.
 env -i PATH=/usr/bin:/bin HOME="$work" RV_QA_OUTER="$out/arm/qemu/qemu-aarch64" \
  RV_QA_ARM_EMULATOR="$out/arm/qemu/qemu-x86_64" \
  "$RV_RUST_HOME/bin/rustc" --edition=2021 -O "$lab/host/qa/nested_policy.rs" -o "$out/qa-nested-policy"
fi
python3 -B "$lab/scripts/check_embeds.py" "$out/guests" "$arm"
(cd "$out/guests" && sha256sum rv-core rv-upload-read rv-forge-pat-policy rv-forge-check-pat > "$out/INPUT-ELF.sha256"
 if [ "$arm" = 1 ]; then sha256sum rv-forge-check-pat-aarch64 >> "$out/INPUT-ELF.sha256"; fi
 sha256sum --strict --check "$out/INPUT-ELF.sha256")
rust "" "" "$RV_RUST_HOME/bin/cargo" build --offline --locked --release --manifest-path "$work/host/Cargo.toml" --target-dir "$work/host-target"
install -m 0500 "$work/host-target/release/rattle-smart-fixture-host" "$out/rattle-smart-fixture-host"
if [ "$arm" = 1 ]; then
 (cd "$out/guests" && sha256sum --strict --check "$out/INPUT-ELF.sha256")
 rust "" "" "$RV_RUST_HOME/bin/cargo" build --offline --locked --release --target aarch64-unknown-linux-musl \
  --manifest-path "$work/host/Cargo.toml" --target-dir "$work/host-target"
 install -m 0500 "$work/host-target/aarch64-unknown-linux-musl/release/rattle-smart-fixture-host" "$out/rattle-smart-fixture-host-aarch64"
fi
(cd "$out/guests" && sha256sum --strict --check "$out/INPUT-ELF.sha256")
echo "Source rebuilt. Generated executables stay in the private build directory."
