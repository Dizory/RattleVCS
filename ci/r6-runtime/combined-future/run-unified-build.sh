#!/bin/bash
# SPDX-License-Identifier: MIT
# Exact future unified source compile/test gate. Not a runtime/release claim.
set -euo pipefail
: "${RV_SOURCE:?}" "${RV_CI:?}" "${CARGO_TARGET_DIR:?}" "${GITHUB_WORKSPACE:?}" "${RUNNER_TEMP:?}" "${RV_SQLITE_LIB:?}"
cd "$RV_SOURCE"
test "$(find . -type f | wc -l)" = 363
test "$(sha256sum SOURCE-FILES.sha256 | cut -d' ' -f1)" = efe169f9fcbfcf6fc1644288accbe44d2cae56ff65ceede497d57a0acf495e64
sha256sum --strict -c SOURCE-FILES.sha256 --quiet
test "$(wc -l < production-binaries.txt)" = 20
sqlite_dir="$(dirname "$RV_SQLITE_LIB")"
(cd "$sqlite_dir"; sha256sum --strict -c libsqlite3.so.0.sha256)
export RUSTFLAGS="-Lnative=$sqlite_dir"
# Runtime tests here are synthetic Cargo test binaries only. Owner supervisor
# tests run separately via private RO bind (no LD_LIBRARY_PATH in product).
export RV_GIT_QA_EMPTY_ROOT="$(mktemp -d "$RUNNER_TEMP/rv-pure-git-qa.XXXXXX")"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
unset RV_REPO_FACTS_QA_DB RV_UI_UNBORN_QA_ROOT RV_UI_CODE_QA_ROOT
export RV_RELEASE_VERSION=0.30.0
LD_LIBRARY_PATH="$sqlite_dir" cargo +1.85.1 test --locked --offline --workspace --all-targets
printf '%s\n' 'Workspace unit/stock fixture checks; 3 optional legacy/browser fixture cases unexecuted, helper-only harnesses not counted.' >> "$GITHUB_STEP_SUMMARY"
cargo +1.85.1 build --release --workspace --bins --locked --offline
while read -r bin; do test -x "$CARGO_TARGET_DIR/release/$bin"; done < production-binaries.txt
# Separate dependency-free sidecar crate; no user data, no network query.
cargo +1.85.1 generate-lockfile --manifest-path release-check/Cargo.toml --offline
cargo +1.85.1 test --manifest-path release-check/Cargo.toml --offline --locked -- --test-threads=1
cargo +1.85.1 build --manifest-path release-check/Cargo.toml --release --offline --locked
test -x "$CARGO_TARGET_DIR/release/rv-release-check"
printf '%s\n' 'Unified exact candidate all-targets compile/test and native release links, including separate sidecar. Not runtime/physical/production acceptance.' >> "$GITHUB_STEP_SUMMARY"
