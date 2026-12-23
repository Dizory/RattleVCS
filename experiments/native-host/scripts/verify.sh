#!/bin/sh
# Only synthetic test repositories, local IPC and loopback fixtures.
set -eu
umask 077
lab=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
test "$(id -u)" -ne 0 || { echo "Use an unprivileged local test account." >&2; exit 2; }
test "$#" -eq 2 || { echo "usage: $0 DETACHED_PUBLIC_029_SOURCE LAB_BUILD_DIRECTORY" >&2; exit 2; }
base=$(realpath -- "$1")
built=$(realpath -- "$2")
python3 -B "$lab/scripts/verify_public029.py" "$base"
(cd "$built" && sha256sum --strict --check NATIVE-LAB.sha256)
: "${RV_RUST_HOME:?set path to verified local Rust 1.85.1 used to build}"
RV_RUST_HOME=$(realpath -- "$RV_RUST_HOME")
test "$(sha256sum < "$RV_RUST_HOME/bin/rustc" | cut -d' ' -f1)" = f8d033fd72e878ec60493788c8bffec2e6c154dcab6f0cb4c145af8ada26a7ed
test "$(sha256sum < "$RV_RUST_HOME/bin/cargo" | cut -d' ' -f1)" = 87e9ff02f95ea17d877e7c4eeb0f365f50fe3827f5afec132131ff3b8031a57e
test "$(sha256sum < "$RV_RUST_HOME/bin/rustdoc" | cut -d' ' -f1)" = 45e24800b42661ca36e2615a275a9a49247d89fcf3f975a1b2bed76df87729b6
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
mkdir "$tmp/cargo" "$tmp/bridge" "$tmp/empty-git"
cp -R "$lab/branch/rust-bridge/." "$tmp/bridge/"
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_TEMPLATE_DIR="$tmp/empty-git"
unset GIT_DIR GIT_WORK_TREE GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
(
  cd "$tmp"
  "$RV_RUST_HOME/bin/rustc" --edition=2021 -O "$lab/branch/probes/slow_worker_fixture.rs" -o "$tmp/slow-worker"
)
bridge_tests() (
  cd "$tmp"
  env -i PATH=/usr/bin:/bin RUSTC="$RV_RUST_HOME/bin/rustc" RUSTDOC="$RV_RUST_HOME/bin/rustdoc" \
    CARGO_HOME="$tmp/cargo" CARGO_NET_OFFLINE=true \
    RV_BRANCH_GUEST="$built/rv-branch-policy" RV_BRANCH_SLOW_WORKER="$tmp/slow-worker" \
    RV_BRANCH_BAD_REPLY="$(realpath "$(command -v cat)")" "$@" \
    "$RV_RUST_HOME/bin/cargo" test --offline --locked --release --manifest-path "$tmp/bridge/Cargo.toml" --target-dir "$tmp/tests"
)
bridge_tests
python3 -B "$lab/branch/test_branch_policy.py" --guest "$built/rv-branch-policy" --base "$base"
RV_SOURCE_CORE_SHA="$(sha256sum < "$built/public-029-guests/rv-core" | cut -d' ' -f1)" \
  bash "$lab/metadata/test/stock-git-parity.sh" "$built/rattle-fixture-host" "$built/public-029-guests/rv-core"
if [ -n "${RV_QEMU_X86_64:-}" ]; then
    q=$(realpath -- "$RV_QEMU_X86_64")
    test "$(sha256sum < "$q" | cut -d' ' -f1)" = 36d35ffe5363bd49bfa9c2b6a048e9fb2e798fea38285a5a45f52d34f9869089
    bridge_tests RV_BRANCH_QEMU="$q"
    python3 -B "$lab/branch/test_branch_policy.py" --guest "$built/rv-branch-policy" --base "$base" --qemu "$q"
fi
if [ -n "${RV_QEMU_AARCH64:-}${RV_ARM_QEMU_X86_64:-}" ]; then
    : "${RV_QEMU_AARCH64:?set both nested QEMU paths}"
    : "${RV_ARM_QEMU_X86_64:?set both nested QEMU paths}"
    RV_SOURCE_CORE_SHA="$(sha256sum < "$built/public-029-guests/rv-core" | cut -d' ' -f1)" \
      bash "$lab/metadata/test/stock-git-parity.sh" "$built/rattle-fixture-host-aarch64" "$built/public-029-guests/rv-core" \
      "$RV_QEMU_AARCH64" "$RV_ARM_QEMU_X86_64"
fi
if [ "${RV_TEST_TLS_FFI:-0}" = 1 ]; then
    mkdir "$tmp/tls"
    bash "$lab/tls-ffi/build.sh" "$tmp/tls"
    python3 -B "$lab/tls-ffi/test_loopback.py" "$tmp/tls/tls_probe"
fi
