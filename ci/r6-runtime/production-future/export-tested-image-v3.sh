#!/bin/bash
# SPDX-License-Identifier: MIT
# Local CI-only optional export, invoked AFTER same image acceptance.
# No registry/release/API/artifact upload, no running service data.
set -euo pipefail
umask 077
test "$#" = 7
image="$1"; arch="$2"; version="$3"; kind="$4"; expected="$5"; source_sha="$6"; output="$7"
[[ "$image" =~ ^sha256:[0-9a-f]{64}$ && "$expected" =~ ^[0-9a-f]{64}$ && "$source_sha" =~ ^[0-9a-f]{64}$ ]]
test "$version" = 0.30.0
[[ "$arch" = amd64 || "$arch" = arm64 ]]
[[ "$kind" = server || "$kind" = release-check ]]
: "${RUNNER_TEMP:?}"
test "$(realpath "$RUNNER_TEMP")" = "$RUNNER_TEMP"
test "$(dirname "$output")" = "$RUNNER_TEMP"
[[ "$(basename "$output")" =~ ^rv-dist-[a-zA-Z0-9._-]+$ ]]
test ! -e "$output" && test ! -L "$output"
test "$(docker image inspect --format '{{.Id}}' "$image")" = "$image"
test "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")" = "linux/$arch"
test "$(docker image inspect --format '{{.Config.User}}' "$image")" = 65532:65532
test "$(docker image inspect --format '{{len .Config.ExposedPorts}} {{len .Config.Volumes}}' "$image")" = '0 0'
test "$(docker image inspect --format '{{.Config.StopSignal}}' "$image")" = SIGTERM
if test "$kind" = server; then
 test "$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image")" = '["/usr/local/bin/rv-owner-supervisor"]'
 test "$(docker image inspect --format '{{json .Config.Cmd}}' "$image")" = '["--operator-launch-full-v2"]'
 doc=/usr/share/doc/rattlevcs
 executable=/usr/local/bin/rv-owner-supervisor
else
 test "$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image")" = '["/usr/local/bin/rv-release-check"]'
 doc=/usr/share/doc/rattlevcs-release-check
 executable=/usr/local/bin/rv-release-check
fi
here="$(dirname "$(realpath "$0")")"
printf '%s  %s\n' c81d29c3b04553c50d8f02295fb20da0669b1833096f8022b593857a6988a05b "$here/verify-saved-image-r1.py" | sha256sum --strict -c -
mkdir -m 700 "$output"
cid="";owned=0
tag="rattlevcs-$kind:$version-linux-$arch"
cleanup(){
 if test -n "$cid"; then docker rm "$cid" >/dev/null || true; fi
 if test "$owned" = 1; then docker image rm "$tag" >/dev/null || true; fi
}
trap cleanup EXIT
# An untouched never-started, network-none container; no mounts or secrets.
cid="$(docker create --pull=never --network=none --read-only --entrypoint "$executable" "$image" --help)"
mkdir -m 700 "$output/notices"
docker cp "$cid:$doc/." "$output/notices/"
docker rm "$cid" >/dev/null;cid=""
test -z "$(find "$output/notices" ! -type f ! -type d -print)"
test "$(find "$output/notices" -type f | wc -l)" -le 128
test "$(sha256sum "$output/notices/NATIVE-RUNTIME-FILES.sha256" | cut -d' ' -f1)" = "$expected"
test -s "$output/notices/SOURCE-FILES.sha256"
if test "$kind" = server; then unified="$output/notices/SOURCE-FILES.sha256"; else unified="$output/notices/UNIFIED-SOURCE-FILES.sha256"; fi
test "$(sha256sum "$unified" | cut -d' ' -f1)" = "$source_sha"
test -s "$output/notices/PROJECT-LICENSE" && test -s "$output/notices/system/packages.txt"
test -s "$output/notices/system/ca-certificates.copyright"
if test "$kind" = server; then
 test -s "$output/notices/system/sqlite-3.55.0.PUBLIC-DOMAIN"
 test -s "$output/notices/system/sqlite-3.55.0-provenance"
else
 test -s "$output/notices/system/libcurl.version"
 test "$(cat "$output/notices/CANDIDATE-VERSION")" = "$version"
fi
# Independent local tag never replaces another image. Only the exact
# already-tested immutable image ID may be saved by this action.
if docker image inspect "$tag" >/dev/null 2>&1; then exit 3; fi
docker tag "$image" "$tag";owned=1
test "$(docker image inspect --format '{{.Id}}' "$tag")" = "$image"
file="RattleVCS-$kind-$version-linux-$arch.docker.tar.gz"
timeout --kill-after=10s 180s docker image save "$tag" | gzip -n -6 > "$output/$file"
timeout 120s gzip -t "$output/$file"
timeout 120s python3 -B "$here/verify-saved-image-r1.py" "$output/$file" "$image" "$tag" "$arch" "$kind" > "$output/ARCHIVE-VERIFIED.json"
cat "$output/ARCHIVE-VERIFIED.json"
printf 'image %s\narchitecture linux/%s\nversion %s\nkind %s\nruntime-manifest %s\nsource-manifest %s\nlocal-only yes\n' "$image" "$arch" "$version" "$kind" "$expected" "$source_sha" > "$output/IMAGE.txt"
(cd "$output"; find notices -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum; sha256sum -- "$file" IMAGE.txt ARCHIVE-VERIFIED.json) > "$output/SHA256SUMS"
(cd "$output"; sha256sum --strict -c SHA256SUMS --quiet)
printf 'PASS local-only %s %s sealed Docker export; archive and complete notice tree. No publication.\n' "$kind" "$arch"
