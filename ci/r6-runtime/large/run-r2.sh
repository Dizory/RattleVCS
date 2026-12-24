#!/bin/bash
# SPDX-License-Identifier: MIT
# Run only on a fresh extracted, SHA-verified independent classic-large-write overlay.
set -euo pipefail
: "${RV_SOURCE:?}" "${CARGO_TARGET_DIR:?}"
scriptdir="$(dirname "$(realpath "$0")")"
: "${GITHUB_WORKSPACE:?}"
base="$GITHUB_WORKSPACE/RattleVCS-Rust-R6-Joint-Component-Preview1.zip"
delta="$GITHUB_WORKSPACE/RattleVCS-R6-Independent-Source-Deltas1.zip"
printf '%s  %s\n' c474975ae6ea9b20ba3da72032f497537d647e1532c1a400789cf641b6bf5a9e "$base" 536551458711a703d1580f4a050b3f5e3d39a6cc2bcf7f61e5665020c68a7ea3 "$delta" | sha256sum --strict -c -
cd "$RV_SOURCE"
unzip -p "$delta" classic-large-write.selected-sha256 | sha256sum --strict -c -
# Test-only module path fix from the actual CI compiler diagnostic.
fix="$scriptdir/R6-classic-journal-test-import.patch"
printf '%s  %s\n' 7dd0d708eaa764ca1d3b231273d0b6e2bee88f195298d19a1bc3647719309a21 "$fix" | sha256sum --strict -c -
git apply --no-index --check "$fix"
git apply --no-index "$fix"
sha256sum --strict -c "$scriptdir/R6-classic-journal-test-import.selected-sha256"
test -f owner/custody/src/roster_write.rs
run_cases() {
  local minimum="$1"
  shift
  local report
  report="$(mktemp)"
  cargo +1.85.1 test --locked --offline "$@" | tee "$report"
  python3 - "$report" "$minimum" <<'CHECK'
import re,sys
data=open(sys.argv[1]).read()
passed=sum(map(int,re.findall(r'test result: ok\. (\d+) passed',data)))
assert passed>=int(sys.argv[2]), (passed,sys.argv[2])
CHECK
  rm "$report"
}
run_cases 5 -p rv-owner-custody --lib write_journal::tests
run_cases 1 -p rv-owner-custody --lib journal_fd::tests
run_cases 2 -p rv-owner-service --bin rv-owner-service classic_shared::tests
# This helper is a main(), not an integration-test harness. Build it as an
# example from its byte-identical original source in the temporary tree only.
mkdir -p large/examples
test ! -e large/examples/portable_stock_fixture.rs
cp large/tests/fixture.rs large/examples/portable_stock_fixture.rs
cmp large/tests/fixture.rs large/examples/portable_stock_fixture.rs
cargo +1.85.1 build --locked --offline -p rv-large --example portable_stock_fixture --release
timeout 15m python3 "$scriptdir/stock_large.py" "$CARGO_TARGET_DIR/release/examples/portable_stock_fixture"
