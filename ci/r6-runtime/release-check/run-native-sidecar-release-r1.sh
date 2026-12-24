#!/bin/bash
# SPDX-License-Identifier: MIT
# Native-only exact-candidate sidecar build + isolated package acceptance.
# This uses a four-file disposable source copy so lockfile generation never
# changes the sealed full source tree. No registry/artifact/release upload.
set -euo pipefail
: "${RV_SOURCE:?}" "${RUNNER_TEMP:?}" "${RV_RELEASE_VERSION:?}" "${RV_EXPECTED_UNIFIED_MANIFEST_SHA256:?}"
test "$RV_RELEASE_VERSION" = 0.30.0
[[ "$RV_EXPECTED_UNIFIED_MANIFEST_SHA256" =~ ^[a-f0-9]{64}$ ]]
test "$#" = 0
test "$(realpath "$RV_SOURCE")" = "$RV_SOURCE"
test "$(id -u)" != 0
arch="$(dpkg --print-architecture)"
case "$arch/$(uname -m)" in amd64/x86_64|arm64/aarch64) ;; *) exit 2;; esac
rustc +1.85.1 -vV | grep -Fx "host: $(uname -m)-unknown-linux-gnu"
cd "$RV_SOURCE"
printf '%s  %s\n' "$RV_EXPECTED_UNIFIED_MANIFEST_SHA256" SOURCE-FILES.sha256 | sha256sum --strict -c -
sha256sum --strict -c SOURCE-FILES.sha256 --quiet
printf '%s  %s\n' \
 d726caff04b1e5e577efc434543ca116d046416a4001e026a4f6602201b8509d release-check/main.rs \
 82d0be48c2b719861e86601ad6d3d08acfcb197a71564505d8d9fe8a3b75cc36 release-check/status.rs \
 48d2c81845e2ee4e7e5a2d9d67cfdad08c2e32bd452f25b0faf39acfcba5a0fa release-check/json.rs \
 2267080ca5caef5e9bf021c9098cbc1230d6f1d6f2e04f8b95ad3fb699265bc5 release-check/Cargo.toml | sha256sum --strict -c -
work="$(mktemp -d "$RUNNER_TEMP/rv-sidecar-build.XXXXXX")"
cleanup(){ rm -rf -- "$work"; }
trap cleanup EXIT
for n in Cargo.toml main.rs status.rs json.rs; do install -m0644 "release-check/$n" "$work/$n"; done
for n in Cargo.toml main.rs status.rs json.rs; do cmp -s "release-check/$n" "$work/$n"; done
export CARGO_TARGET_DIR="$work/target"
export CARGO_NET_OFFLINE=true
export RV_RELEASE_VERSION
# No native server compiler flags or foreign linker inherited.
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_TARGET
cargo +1.85.1 generate-lockfile --manifest-path "$work/Cargo.toml" --offline
cargo +1.85.1 test --manifest-path "$work/Cargo.toml" --offline --locked -- --test-threads=1
cargo +1.85.1 build --manifest-path "$work/Cargo.toml" --release --offline --locked
for n in Cargo.toml main.rs status.rs json.rs; do cmp -s "release-check/$n" "$work/$n"; done
test -x "$CARGO_TARGET_DIR/release/rv-release-check"
here="$(dirname "$(realpath "$0")")"
bash "$here/package-sidecar-r4.sh" "$arch" "$RV_SOURCE" "$CARGO_TARGET_DIR/release/rv-release-check" "$RV_RELEASE_VERSION"
sha256sum --strict -c SOURCE-FILES.sha256 --quiet
