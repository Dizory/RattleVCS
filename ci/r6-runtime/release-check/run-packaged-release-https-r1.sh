#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Invoke inside local sidecar-packaging job after image/manifest/native smoke
# verified and before its cleanup. No pull, no build, no external traffic.
set -euo pipefail
test "$#" = 3
: "${RV_SOURCE:?}" "${RV_EXPECTED_UNIFIED_MANIFEST_SHA256:?}"
here="$(cd "$(dirname "$0")" && pwd)"
image="$1"; runtime_manifest="$(realpath "$2")"; release="$3"
[[ "$image" =~ ^sha256:[a-f0-9]{64}$ ]]
[[ "$RV_EXPECTED_UNIFIED_MANIFEST_SHA256" =~ ^[a-f0-9]{64}$ ]]
test "$release" = 0.30.0
cd "$RV_SOURCE"
printf '%s  %s\n' "$RV_EXPECTED_UNIFIED_MANIFEST_SHA256" SOURCE-FILES.sha256 | sha256sum --strict -c -
sha256sum --strict -c SOURCE-FILES.sha256 --quiet
# The exact checker is unchanged in the integrated candidate.
printf '%s  %s\n' \
 d726caff04b1e5e577efc434543ca116d046416a4001e026a4f6602201b8509d release-check/main.rs \
 82d0be48c2b719861e86601ad6d3d08acfcb197a71564505d8d9fe8a3b75cc36 release-check/status.rs \
 48d2c81845e2ee4e7e5a2d9d67cfdad08c2e32bd452f25b0faf39acfcba5a0fa release-check/json.rs \
 63f53fbb4d8e1cf807110e257282b63f5c3a6724fdbf4fcde5e2af257c93434d "$here/docker-release-https-r3.py" | sha256sum --strict -c -
test -s "$runtime_manifest"
# Local package script supplies the exact local image ID and rootfs SHA
# manifest. Fixture independently copies its embedded manifest from that ID.
env -u LD_LIBRARY_PATH timeout --kill-after=20s 360s /usr/bin/python3 -B "$here/docker-release-https-r3.py" "$image" "$runtime_manifest" "$release"
sha256sum --strict -c SOURCE-FILES.sha256 --quiet
