#!/bin/sh
# Linux x86-64 offline build. The compiler, stdlib, linkers and POSIX tools are external.
set -eu
umask 077
lab=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
test "$(id -u)" -ne 0 || { echo "Use an unprivileged local build account." >&2; exit 2; }
test "$#" -eq 2 || { echo "usage: $0 DETACHED_PUBLIC_029_SOURCE NEW_BUILD_DIRECTORY" >&2; exit 2; }
base=$(realpath -- "$1")
out=$(realpath -m -- "$2")
test ! -e "$out" && test ! -L "$out" && test ! -L "$2"
case "$out/" in "$base/"*|"$lab/"*) echo "Use a separate build directory." >&2; exit 2;; esac
test "$(uname -s)" = Linux && test "$(uname -m)" = x86_64
case "${RV_BUILD_ARM64:-0}" in 0|1) ;; *) exit 2;; esac
: "${RATTLE_HOME:?set path to verified extracted rattleup}"
: "${RV_RATTLE_ARCHIVE:?set path to the exact local rattleup archive}"
: "${RV_RUST_HOME:?set path to the installed pinned Rust toolchain}"
: "${RV_RUST_DIST:?set path to a directory of pinned local Rust archives}"
export RATTLE_HOME
RATTLE_HOME=$(realpath -- "$RATTLE_HOME")
RV_RUST_HOME=$(realpath -- "$RV_RUST_HOME")
RV_RUST_DIST=$(realpath -- "$RV_RUST_DIST")
python3 -B "$lab/scripts/verify_public029.py" "$base"
echo 'Verify the supplied Rattle release and installed component inventory'
test "$(sha256sum < "$RV_RATTLE_ARCHIVE" | cut -d' ' -f1)" = 71fce15c5c67b74e81a5236d9e5d1a3018adb6ad7244cd82bafa6cd810b3d78f
(cd "$RATTLE_HOME" &&
 echo '2fca13862308af29da7403563449af779faec383fdfec92e26cd302d97b0baac  SHA256SUMS' | sha256sum -c - &&
 sha256sum --strict --check --status SHA256SUMS)
set -- "$RV_RUST_DIST" "$RV_RUST_HOME"
[ "${RV_BUILD_ARM64:-0}" != 1 ] || set -- "$@" --arm64
python3 -B "$lab/scripts/verify_rust_inputs.py" "$@"
mkdir -- "$out"
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$build/metadata" "$build/branch" "$build/cargo-home"
cp -R -- "$lab/metadata/." "$build/metadata/"
cp -R -- "$lab/branch/rust-bridge/." "$build/branch/"
sh "$base/scripts/build-native.sh" "$out/public-029-guests"
(cd "$out/public-029-guests" && sha256sum --strict --check NATIVE-BUILD.sha256)
sh "$lab/branch/build-guest.sh" "$out/rv-branch-policy"
export RUSTC="$RV_RUST_HOME/bin/rustc"
rust() {
    env -i PATH=/usr/bin:/bin RUSTC="$RUSTC" CARGO_HOME="$build/cargo-home" CARGO_NET_OFFLINE=true \
      CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$build=/rattlevcs-lab" RV_PUBLIC_GUEST_FILE="$out/public-029-guests/rv-core" \
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$RV_RUST_HOME/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" \
      "$RV_RUST_HOME/bin/cargo" "$@"
}
(cd "$build" && rust build --offline --locked --release --manifest-path "$build/metadata/Cargo.toml" --target-dir "$build/metadata-out")
(cd "$build" && rust build --offline --locked --release --manifest-path "$build/branch/Cargo.toml" --target-dir "$build/branch-out")
install -m 0555 "$build/metadata-out/release/rattle-fixture-host" "$out/"
install -m 0555 "$build/branch-out/release/rattlevcs-branch-bridge" "$out/"
if [ "${RV_BUILD_ARM64:-0}" = 1 ]; then
    (cd "$build" && rust build --offline --locked --release --target aarch64-unknown-linux-musl --manifest-path "$build/metadata/Cargo.toml" --target-dir "$build/metadata-out")
    (cd "$build" && rust build --offline --locked --release --target aarch64-unknown-linux-musl --manifest-path "$build/branch/Cargo.toml" --target-dir "$build/branch-out")
    install -m 0555 "$build/metadata-out/aarch64-unknown-linux-musl/release/rattle-fixture-host" "$out/rattle-fixture-host-aarch64"
    install -m 0555 "$build/branch-out/aarch64-unknown-linux-musl/release/rattlevcs-branch-bridge" "$out/rattlevcs-branch-bridge-aarch64"
fi
(cd "$out" && sha256sum rv-branch-policy rattle-fixture-host rattlevcs-branch-bridge public-029-guests/rv-core >NATIVE-LAB.sha256 &&
 if [ "${RV_BUILD_ARM64:-0}" = 1 ]; then
   sha256sum rattle-fixture-host-aarch64 rattlevcs-branch-bridge-aarch64 >>NATIVE-LAB.sha256
 fi)
echo "Built from source. Outputs stay local; this is not a deployment build."
