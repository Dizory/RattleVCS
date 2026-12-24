#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Exact unified merge candidate, independent peer/Wake acceptance lane.
# Actual Rust signer/TLS transport + receiver/harness; synthetic strict owner API.
set -euo pipefail
: "${RV_SOURCE:?}" "${CARGO_TARGET_DIR:?}" "${RUNNER_TEMP:?}"
here="$(cd "$(dirname "$0")" && pwd)"
cd "$RV_SOURCE"
test "$(sha256sum SOURCE-FILES.sha256 | cut -d' ' -f1)" = edd3be4e5f037b5b2ee52ecbb4844594ea82a7d10a124ca3afb6e198b88c8ae3
sha256sum --strict -c SOURCE-FILES.sha256 --quiet
# Exact audited R3 inputs: original scripts are unchanged.
printf '%s  %s\n' \
 b09a8d1805f81fe8bc43b1ba5640867a9a2225d4a318e73430179d4d3a7218f9 "$here/run-wake-r3.sh" \
 56beb36a150e4fa0c63caaeb18f1cf660bccdc206b3e567e26d66a9d0a3e18b1 "$here/signed-probe-r3.rs" \
 9b34b9d1b82773b2f5c2af88f5f311ece715826710eb5b323c50cacc061d238a "$here/transport-receiver-r3.py" \
 65f0ce6440ae032795510efa10a8d4d6a2097080e9d92cd50cca73553624b54e "$here/loopback-only.py" | sha256sum --strict -c -
# Build from exact unified source, not historical fixture binaries. A fresh
# CI job may need preconfigured SQLite target library from common setup;
# receiver/harness are native release optimized binaries.
export RV_RELEASE_VERSION=0.30.0
test -x "$CARGO_TARGET_DIR/release/rv-local-wake-receiver"
test -x "$CARGO_TARGET_DIR/release/rv-harness-receipt"
for b in rv-local-wake-receiver rv-harness-receipt; do
 f="$CARGO_TARGET_DIR/release/$b"; test -x "$f"
 LC_ALL=C readelf -hW "$f" | grep -Eq 'Machine:.*Advanced Micro Devices X86-64'
 LC_ALL=C readelf -dW "$f" > "$RUNNER_TEMP/$b.wake-readelf"
 if grep -Eq '\((RUNPATH|RPATH)\)' "$RUNNER_TEMP/$b.wake-readelf"; then exit 65; fi
 # Runtime proof must not use a search-path override to load foreign code.
 if grep -Eq '\(NEEDED\).*libsqlite3' "$RUNNER_TEMP/$b.wake-readelf"; then
  echo 'Unexpected sqlite dependency in direct receiver/harness lane; require same pinned runtime library isolation as owner.' >&2; exit 65
 fi
 sha256sum "$f"
done
# actions/setup-python legitimately exports its Python loader directory.
# Keep the enclosing hosted setup untouched; the actual native QA process
# tree does not inherit loader overrides. Declared ELF guards remain above.
# r3 already checks exact peer route and requires private user/PID/mount/net,
# TLSv1.3, valid canonical signature and denies wrong CA/revoked/forged/
# correctly signed noncanonical; empty queue 503 -> receipt 204 -> replay 204.
env -u LD_LIBRARY_PATH bash -c 'test -z "${LD_LIBRARY_PATH:-}"; exec bash "$@"' _ "$here/run-wake-r3.sh" "$RV_SOURCE" "$CARGO_TARGET_DIR/release"
sha256sum --strict -c SOURCE-FILES.sha256 --quiet
printf '%s\n' 'Unified exact candidate: peer route contract plus actual native signer/TLS transport -> real receiver -> native harness. Synthetic owner API; NOT real queued sender worker, owner DB/subscription/custody or full joint-runtime acceptance.' >> "${GITHUB_STEP_SUMMARY:-/dev/stdout}"
