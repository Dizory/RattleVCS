#!/bin/sh
# Build the local fixture and independent writer QA from reviewed public source.
set -eu
umask 077
test "$(id -u)" != 0 && test "$(uname -s)" = Linux && test "$(uname -m)" = x86_64
if [ "$#" -ne 3 ] && [ "$#" -ne 6 ]; then
 echo "usage: $0 DETACHED_PUBLIC_029_SOURCE SMART_READ_SOURCE NEW_OUT [AMD64_INDEX ARM64_INDEX DEB_FILES]" >&2; exit 2
fi
lab=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
base=$(realpath -- "$1"); read=$(realpath -- "$2"); out=$(realpath -m -- "$3")
test ! -e "$out" && test ! -L "$3"
case "$out/" in "$base/"*|"$read/"*|"$lab/"*) echo "Use a separate private build directory." >&2; exit 2;; esac
: "${RATTLE_HOME:?Set the pinned local Rattle distribution}"
: "${RV_RUST_HOME:?Set the pinned local Rust and Cargo distribution}"
RATTLE_HOME=$(realpath -- "$RATTLE_HOME"); RV_RUST_HOME=$(realpath -- "$RV_RUST_HOME")
export RATTLE_HOME RV_RUST_HOME
(cd "$lab" && sha256sum --strict --check --status SOURCE-FILES.sha256)
"$lab/scripts/check_read.sh" "$read"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/host" "$work/writer" "$work/cargo-home"
cp -R -- "$read/host/src" "$read/host/Cargo.toml" "$read/host/Cargo.lock" "$work/host/"
cp -R -- "$lab/writer/." "$work/writer/"
cmp -s -- "$lab/auth_witness.rs" "$read/auth_witness.rs"
install -m 0600 -- "$read/auth_witness.rs" "$work/auth_witness.rs"
install -m 0600 -- "$read/pat/src/schema6-public029.sql" "$work/writer/src/schema6-public029.sql"
(cd "$work/host" && git apply --check "$lab/HOST-OVERLAY.patch" && git apply "$lab/HOST-OVERLAY.patch" &&
 sha256sum --strict --check "$lab/HOST-RESULT.sha256" && test "$(find . -type f | wc -l)" -eq 10)
mkdir -m 0700 -- "$out"
arm=0
if [ "$#" = 6 ]; then
 arm=1
 "$read/scripts/build.sh" "$base" "$out/read" "$4" "$5" "$6"
else
 "$read/scripts/build.sh" "$base" "$out/read"
fi
# The shared build used the exact detached public .29 source and attested all its inputs.
(cd "$out/read/core" && sha256sum --strict --check NATIVE-BUILD.sha256)
(cd "$out/read/guests" && sha256sum --strict --check ../INPUT-ELF.sha256)
mkdir "$out/guests" "$out/qa"
bin="$out/guests"
export LC_ALL=C
link_input() { install -m 0500 -- "$1" "$bin/$2.verified"; }
for g in rv-core rv-pack rv-indexpack; do link_input "$out/read/core/$g" "$g.x86_64"; done
for g in rv-upload-read rv-forge-pat-policy rv-forge-check-pat; do link_input "$out/read/guests/$g" "$g.x86_64"; done
if [ "$arm" = 1 ]; then link_input "$out/read/guests/rv-forge-check-pat-aarch64" rv-forge-check-pat.aarch64; fi
env -i PATH=/usr/bin:/bin HOME="$work" RATTLE_HOME="$RATTLE_HOME" \
 sh "$lab/receive/build.sh" "$bin/rv-receive-plan.x86_64.verified"
env -i PATH=/usr/bin:/bin HOME="$work" RATTLE_HOME="$RATTLE_HOME" \
 sh "$lab/writer/build-policy.sh" "$bin/rv-forge-write-policy.x86_64.verified"
python3 -B "$lab/scripts/check_embeds.py" "$bin" "$arm"
(cd "$bin" && sha256sum -- *.verified > "$out/INPUT-ELF.sha256" && sha256sum --strict --check "$out/INPUT-ELF.sha256")
native_so() {
 test -f "$1"; file=$(realpath -- "$1")
 readelf -h "$file" | grep -F 'Advanced Micro Devices X86-64' >/dev/null
 readelf -d "$file" | grep '(SONAME)' | grep -F "[$2]" >/dev/null
 printf '%s\n' "$file"
}
xsql=$(native_so "${RV_NATIVE_SQLITE:-$(cc -print-file-name=libsqlite3.so.0)}" libsqlite3.so.0)
xcrypto=$(native_so "${RV_NATIVE_CRYPTO:-$(cc -print-file-name=libcrypto.so.3)}" libcrypto.so.3)
sdk="$out/read/arm"
rust() {
  sql="$1"; crypto="$2"; shift 2
  env -i PATH=/usr/bin:/bin HOME="$work" LC_ALL=C CARGO_HOME="$work/cargo-home" CARGO_NET_OFFLINE=true \
    RUSTC="$RV_RUST_HOME/bin/rustc" RUSTDOC="$RV_RUST_HOME/bin/rustdoc" \
    CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$work=/rattlevcs-ff-lab" \
    RV_SQLITE_LIB="$sql" RV_OPENSSL_CRYPTO_LIB="$crypto" \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="$sdk/ld-cross" \
    RV_CORE_ELF="$bin/rv-core.x86_64.verified" RV_WIRE_ELF="$bin/rv-upload-read.x86_64.verified" \
    RV_POLICY_ELF="$bin/rv-forge-pat-policy.x86_64.verified" RV_X86_AUTH_ELF="$bin/rv-forge-check-pat.x86_64.verified" \
    RV_ARM_AUTH_ELF="$bin/rv-forge-check-pat.aarch64.verified" RV_RECEIVE_ELF="$bin/rv-receive-plan.x86_64.verified" \
    RV_INDEX_ELF="$bin/rv-indexpack.x86_64.verified" RV_PACK_ELF="$bin/rv-pack.x86_64.verified" \
    RV_WRITE_ELF="$bin/rv-forge-write-policy.x86_64.verified" \
    "$RV_RUST_HOME/bin/cargo" "$@"
}
build_one() {
  sql="$1"; crypto="$2"; suffix="$3"; path="$4"; shift 4
  (cd "$bin" && sha256sum --strict --check "$out/INPUT-ELF.sha256")
  rust "$sql" "$crypto" build --offline --locked --release --no-default-features \
    --manifest-path "$work/host/Cargo.toml" --target-dir "$work/host-out" "$@"
  install -m 0500 "$work/host-out/$path/release/rattle-smart-push-fixture-host" "$out/rattle-smart-push-fixture-host$suffix"
  # Crash-test hooks appear only in this *separate, QA-only* Rust target.
  rust "$sql" "$crypto" build --offline --locked --release --no-default-features --features qa-hooks --bins --examples \
    --manifest-path "$work/writer/Cargo.toml" --target-dir "$work/qa-out" "$@"
  install -m 0500 "$work/qa-out/$path/release/rv-forge-push-fence-lab" "$out/qa/fence$suffix"
  install -m 0500 "$work/qa-out/$path/release/examples/pinned_pair" "$out/qa/pinned-pair$suffix"
  if grep -aqF 'RWF1 READY' "$out/rattle-smart-push-fixture-host$suffix"; then exit 1; fi
  grep -aqF 'RWF1 READY' "$out/qa/fence$suffix"
}
cd "$work"
build_one "$xsql" "$xcrypto" '' ''
if [ "$arm" = 1 ]; then
 a="$sdk/sysroot/usr/lib/aarch64-linux-gnu"
 build_one "$a/libsqlite3.so.0" "$a/libcrypto.so.3" -aarch64 aarch64-unknown-linux-gnu \
   --target aarch64-unknown-linux-gnu
 env -i PATH=/usr/bin:/bin HOME="$work" RV_QA_OUTER="$sdk/qemu/qemu-aarch64" RV_QA_ARM_EMULATOR="$sdk/qemu/qemu-x86_64" \
   "$RV_RUST_HOME/bin/rustc" --edition=2021 -O "$lab/qa/nested_policy.rs" -o "$out/qa/smart-nested-policy"
 env -i PATH=/usr/bin:/bin HOME="$work" RV_QA_QEMU_ARM="$sdk/qemu/qemu-aarch64" RV_QA_ARM_HOST_QEMU_X86="$sdk/qemu/qemu-x86_64" \
   "$RV_RUST_HOME/bin/rustc" --edition=2021 -O "$lab/writer/qa/nested_qemu_wrapper.rs" -o "$out/qa/writer-nested-policy"
fi
(cd "$bin" && sha256sum --strict --check "$out/INPUT-ELF.sha256")
echo "Verified source-only rebuild; native artifacts and test executables are private build outputs."
