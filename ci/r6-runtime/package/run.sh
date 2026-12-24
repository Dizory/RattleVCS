#!/bin/bash
# SPDX-License-Identifier: MIT
# Hosted Ubuntu amd64 local OCI smoke only. No registry, real volumes, ports or deployment.
set -euo pipefail
: "${RV_SOURCE:?}" "${CARGO_TARGET_DIR:?}" "${RUNNER_TEMP:?}" "${GITHUB_WORKSPACE:?}"
here="$(dirname "$(realpath "$0")")"
test "$(uname -m)" = x86_64
test "$(dpkg --print-architecture)" = amd64
test "$(id -u)" != 0
command -v docker; docker info --format '{{.OSType}}' | grep -Fx linux
cd "$RV_SOURCE"
printf '%s  %s\n' c474975ae6ea9b20ba3da72032f497537d647e1532c1a400789cf641b6bf5a9e "$GITHUB_WORKSPACE/RattleVCS-Rust-R6-Joint-Component-Preview1.zip" b1921276564a95b4bcf7dca79f242c6e044719f554f42664982c023a02bd0eda "$here/make-runtime.sh" | sha256sum --strict -c -
sha256sum --strict -c SOURCE-FILES.sha256 --quiet
test "$(find . -type f | wc -l)" = 354
test "$(wc -l < production-binaries.txt)" = 20
cargo +1.85.1 build --release --workspace --bins --locked --offline
ctx="$(mktemp -d "$RUNNER_TEMP/rv-oci-context.XXXXXX")"
fixture="$(mktemp -d "$RUNNER_TEMP/rv-oci-fixture.XXXXXX")"
tag="rattlevcs-r6-local-ci:$(basename "$ctx" | tr '[:upper:]' '[:lower:]')"
iid="$ctx/image-id"
cleanup(){
  if test -s "$iid"; then docker image rm "$(cat "$iid")" >/dev/null || true; fi
  if test -d "$fixture"; then sudo -n chown -R "$(id -u):$(id -g)" "$fixture"; fi
  rm -rf -- "$ctx" "$fixture"
}
trap cleanup EXIT
sh "$here/make-runtime.sh" amd64 "$CARGO_TARGET_DIR/release" production-binaries.txt "$ctx/rootfs"
root="$ctx/rootfs"
doc="$root/usr/share/doc/rattlevcs"
install -d "$doc/system"
cp -R NOTICE/. "$doc/"
install -m 0644 LICENSE "$doc/PROJECT-LICENSE"
install -m 0644 SOURCE-FILES.sha256 "$doc/SOURCE-FILES.sha256"
install -m 0644 "$ctx/rootfs.RUNTIME-FILES.sha256" "$doc/NATIVE-RUNTIME-FILES.sha256"
# Every copied dynamic library, loader and CA bundle must have the owning
# installed Debian/Ubuntu package's actual copyright; no guessed list.
pkg_notice(){
  local path="$1" hit pkg
  hit="$(dpkg-query -S "$path" 2>/dev/null || true)"
  if test -z "$hit" && [[ "$path" == /usr/lib/* ]]; then
    hit="$(dpkg-query -S "${path#/usr}" 2>/dev/null || true)"
  fi
  test "$(printf '%s\n' "$hit" | grep -c ': /')" = 1
  pkg="${hit%%: /*}"
  [[ "$pkg" =~ ^[a-z0-9][a-z0-9.+-]*(:amd64)?$ ]]
  local name="${pkg%:amd64}"
  test -s "/usr/share/doc/$name/copyright"
  install -m 0644 "/usr/share/doc/$name/copyright" "$doc/system/$name.copyright"
  dpkg-query -W -f='${binary:Package}=${Version}\n' "$pkg" >> "$doc/system/packages.unsorted"
}
pkg_notice "$(readlink -f /lib64/ld-linux-x86-64.so.2)"
# Bundle generated from the installed ca-certificates package, not an
# arbitrary network-fetched certificate file; record exact package version.
test -s /usr/share/doc/ca-certificates/copyright
install -m0644 /usr/share/doc/ca-certificates/copyright "$doc/system/ca-certificates.copyright"
dpkg-query -W -f='${binary:Package}=${Version}\n' ca-certificates >> "$doc/system/packages.unsorted"
for f in "$root/usr/lib/x86_64-linux-gnu"/*; do pkg_notice "$(readlink -f "/usr/lib/x86_64-linux-gnu/${f##*/}")"; done
sort -u "$doc/system/packages.unsorted" > "$doc/system/packages.txt"
rm "$doc/system/packages.unsorted"
test "$(find "$root/usr/local/bin" -type f | wc -l)" = 20
# Source-only packaging tool emits only regular rootfs files.
test -z "$(find "$root" -type l -print)"
test -z "$(find "$root" -type f \( -name sh -o -name bash -o -name 'python*' -o -name git -o -name '*qemu*' -o -name 'rattle' \) -print)"
(cd "$root"; sha256sum --strict -c usr/share/doc/rattlevcs/NATIVE-RUNTIME-FILES.sha256 --quiet)
cat > "$ctx/Dockerfile" <<'DOCKER'
FROM scratch
COPY --chown=0:0 rootfs/ /
USER 65532:65532
WORKDIR /state
ENV HOME=/state PATH=/usr/local/bin SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/rv"]
CMD ["--help"]
DOCKER
docker build --network=none --pull=false --no-cache --iidfile "$iid" -t "$tag" "$ctx"
image="$(cat "$iid")"
test "$(docker image inspect --format '{{.Config.User}}' "$image")" = 65532:65532
test "$(docker image inspect --format '{{len .Config.ExposedPorts}} {{len .Config.Volumes}}' "$image")" = '0 0'
opts=(--rm --pull=never --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=64)
docker run "${opts[@]}" "$image" --help
docker run "${opts[@]}" --entrypoint /usr/local/bin/rv-owner-supervisor "$image" --help
# The new bind mount is the sole writable area; no existing Docker volumes.
printf 'native OCI fixture\n' > "$fixture/fixture.txt"
sudo -n chown -R 65532:65532 "$fixture"
docker run "${opts[@]}" --mount "type=bind,src=$fixture,dst=/state" "$image" -C /state init
docker run "${opts[@]}" --mount "type=bind,src=$fixture,dst=/state" "$image" -C /state add fixture.txt
docker run "${opts[@]}" --mount "type=bind,src=$fixture,dst=/state" -e GIT_AUTHOR_NAME=Fixture -e GIT_AUTHOR_EMAIL=fixture@example.invalid -e GIT_COMMITTER_NAME=Fixture -e GIT_COMMITTER_EMAIL=fixture@example.invalid "$image" -C /state commit -m native-oci
docker run "${opts[@]}" --mount "type=bind,src=$fixture,dst=/state" "$image" -C /state log | grep -F native-oci
sudo -n chown -R "$(id -u):$(id -g)" "$fixture"
test "$(git -C "$fixture" show HEAD:fixture.txt)" = 'native OCI fixture'
git -C "$fixture" fsck --strict --full --no-dangling
printf 'PASS local release-optimized amd64 OCI; 20 ELF; closure/licenses; read-only network-none non-root CLI; stock Git oracle. No registry push/server/ARM runtime.\n'
