#!/bin/bash
# SPDX-License-Identifier: MIT
# Unified candidate, hosted Ubuntu native x86-64/ARM64 OCI smoke only (not the physical phone). No registry, real volumes, ports or deployment.
set -euo pipefail
: "${RV_SOURCE:?}" "${CARGO_TARGET_DIR:?}" "${RUNNER_TEMP:?}" "${GITHUB_WORKSPACE:?}"
here="$(dirname "$(realpath "$0")")/../package-r3"
arch="$(dpkg --print-architecture)"
: "${RV_OCI_PROFILE:?}" # full-amd64 or full-arm64; no implicit defaults
case "$RV_OCI_PROFILE/$arch" in full-amd64/amd64|full-arm64/arm64) ;; *) exit 2;; esac
case "$arch" in
  amd64) machine=x86_64; multiarch=x86_64-linux-gnu; loader=/lib64/ld-linux-x86-64.so.2; elf_machine='Advanced Micro Devices X86-64';;
  arm64) machine=aarch64; multiarch=aarch64-linux-gnu; loader=/lib/ld-linux-aarch64.so.1; elf_machine='AArch64';;
  *) exit 2;;
esac
test "$(uname -m)" = "$machine"
: "${RV_SQLITE_LIB:?}"
test "$(realpath "$RV_SQLITE_LIB")" = "$RV_SQLITE_LIB"
test "${RV_SQLITE_LIB##*/}" = libsqlite3.so.0
sqlite_dir="$(dirname "$RV_SQLITE_LIB")"
test "$(openssl dgst -sha3-256 -r "$sqlite_dir/amalgamation.zip" | awk '{print $1}')" = d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214
test "$(openssl dgst -sha3-256 -r "$sqlite_dir/sqlite3.c" | awk '{print $1}')" = 0ec0baba5c3f7d2a1b50193495f90d4336bf218d7d10ee29af0c7dedf16d3156
(cd "$sqlite_dir"; sha256sum --strict -c libsqlite3.so.0.sha256)
RV_SQLITE_PROVENANCE="$sqlite_dir/LICENSE.sqlite.txt"
test -s "$RV_SQLITE_PROVENANCE"
sqlite_sha="$(sha256sum "$RV_SQLITE_LIB" | cut -d' ' -f1)"
python3 - "$RV_SQLITE_LIB" <<'SQLITE'
import ctypes,sys
lib=ctypes.CDLL(sys.argv[1])
lib.sqlite3_libversion.restype=ctypes.c_char_p
assert lib.sqlite3_libversion()==b"3.55.0"
lib.sqlite3_libversion_number.restype=ctypes.c_int
assert lib.sqlite3_libversion_number()==3055000
SQLITE
test "$(LC_ALL=C readelf -hW "$RV_SQLITE_LIB" | sed -n 's/^ *Machine: *//p')" = "$elf_machine"
test "$(LC_ALL=C readelf -dW "$RV_SQLITE_LIB" | sed -n 's/^.*(SONAME).*\[\([^]]*\)\].*$/\1/p')" = libsqlite3.so.0
test "$(id -u)" != 0
command -v docker; docker info --format '{{.OSType}} {{.Architecture}}' | grep -Ex "linux ($machine|$arch)"
cd "$RV_SOURCE"
# Direct materialized source only: no old ZIP, patch replay or reconstruction.
test "$RV_SOURCE" = "$GITHUB_WORKSPACE/rust"
printf '%s  %s\n' 78c5fd33b0bf693be652b5d283a0496d536d5afbc3391d95553a9b40a151a570 "$here/make-runtime.sh" | sha256sum --strict -c -
sha256sum --strict -c SOURCE-FILES.sha256 --quiet
# Source manifest replaced only in the independently verified combined
# candidate tree before invoking this package helper.
test "$(sha256sum SOURCE-FILES.sha256 | cut -d' ' -f1)" = 1f0705ad8a6016eb12cc63d848eaac6d2ca2b96d5609f1e4a695ec2da602780c
test "$(find . -type f | wc -l)" = 377
: "${RV_RELEASE_VERSION:?Explicit candidate version required}"
test "$(wc -l < production-binaries.txt)" = 20
rustc +1.85.1 -vV | grep -Fx "host: $machine-unknown-linux-gnu"
RUSTFLAGS="${RUSTFLAGS:-} -Lnative=$(dirname "$RV_SQLITE_LIB")" cargo +1.85.1 build --release --workspace --bins --locked --offline
ctx="$(mktemp -d "$RUNNER_TEMP/rv-oci-context.XXXXXX")"
fixture="$(mktemp -d "$RUNNER_TEMP/rv-oci-fixture.XXXXXX")"
tag="rattlevcs-r6-unified-$arch-local-ci:$(basename "$ctx" | tr '[:upper:]' '[:lower:]')"
iid="$ctx/image-id"
cleanup(){
  if test -n "${cid:-}"; then docker rm "$cid" >/dev/null || true; fi
  if test -s "$iid"; then docker image rm "$tag" >/dev/null || true; fi
  if test -d "$fixture"; then sudo -n chown -R "$(id -u):$(id -g)" "$fixture"; fi
  rm -rf -- "$ctx" "$fixture"
}
trap cleanup EXIT
sh "$here/make-runtime.sh" "$arch" "$CARGO_TARGET_DIR/release" production-binaries.txt "$ctx/rootfs" "$RV_SQLITE_LIB"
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
  [[ "$pkg" =~ ^[a-z0-9][a-z0-9.+-]*(:$arch)?$ ]]
  local name="${pkg%:$arch}"
  test -s "/usr/share/doc/$name/copyright"
  install -m 0644 "/usr/share/doc/$name/copyright" "$doc/system/$name.copyright"
  dpkg-query -W -f='${binary:Package}=${Version}\n' "$pkg" >> "$doc/system/packages.unsorted"
}
pkg_notice "$(readlink -f "$loader")"
# Bundle generated from the installed ca-certificates package, not an
# arbitrary network-fetched certificate file; record exact package version.
test -s /usr/share/doc/ca-certificates/copyright
install -m0644 /usr/share/doc/ca-certificates/copyright "$doc/system/ca-certificates.copyright"
dpkg-query -W -f='${binary:Package}=${Version}\n' ca-certificates >> "$doc/system/packages.unsorted"
for f in "$root/usr/lib/$multiarch"/*; do
  if test "${f##*/}" = libsqlite3.so.0; then continue; fi
  pkg_notice "$(readlink -f "/usr/lib/$multiarch/${f##*/}")"
done
test "$(sha256sum "$root/usr/lib/$multiarch/libsqlite3.so.0" | cut -d' ' -f1)" = "$sqlite_sha"
install -m0644 "$RV_SQLITE_PROVENANCE" "$doc/system/sqlite-3.55.0-provenance"
install -m0644 "$sqlite_dir/official-archive.sha3-256" "$doc/system/sqlite-3.55.0-archive.sha3-256"
install -m0644 "$sqlite_dir/official-sqlite3-c.sha3-256" "$doc/system/sqlite-3.55.0-source.sha3-256"
printf '%s  %s\n' "$sqlite_sha" "/usr/lib/$multiarch/libsqlite3.so.0" > "$doc/system/sqlite-3.55.0-compiled.sha256"
cat > "$doc/system/sqlite-3.55.0.PUBLIC-DOMAIN" <<'NOTICE'
SQLite source code is in the public domain. See upstream public domain dedication:
https://sqlite.org/copyright.html
This local image contains SQLite 3.55.0, built from the pinned upstream amalgamation
identified by the associated provenance record, not the distribution libsqlite3.
NOTICE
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
DOCKER
cat >> "$ctx/Dockerfile" <<'DOCKER'
ENTRYPOINT ["/usr/local/bin/rv-owner-supervisor"]
CMD ["--operator-launch-full-v2"]
DOCKER
docker build --network=none --pull=false --no-cache --iidfile "$iid" -t "$tag" "$ctx"
image="$(cat "$iid")"
test "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")" = "linux/$arch"
test "$(docker image inspect --format '{{.Config.User}}' "$image")" = 65532:65532
test "$(docker image inspect --format '{{len .Config.ExposedPorts}} {{len .Config.Volumes}}' "$image")" = '0 0'
opts=(--rm --pull=never --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=64)
sqlusers=0
while IFS= read -r bin; do
  if readelf -dW "$root/usr/local/bin/$bin" | grep -F '(NEEDED)' | grep -Fq '[libsqlite3.so.0]'; then
    resolved="$(docker run "${opts[@]}" --entrypoint "$loader" "$image" --list "/usr/local/bin/$bin")"
    grep -Fq "libsqlite3.so.0 => /usr/lib/$multiarch/libsqlite3.so.0" <<<"$resolved"
    sqlusers=$((sqlusers+1))
  fi
done < production-binaries.txt
test "$sqlusers" -ge 5
echo "Pinned SQLite loader verified for $sqlusers runtime binaries"
# Confirm the exact admitted binary bytes in a fresh container created only
# to extract this single library. No service is started and no volumes attach.
cid="$(docker create --pull=never --network=none --read-only "$image" --help)"
docker cp "$cid:/usr/lib/$multiarch/libsqlite3.so.0" "$ctx/image-sqlite.so"
docker rm "$cid" >/dev/null
cid=""
test "$(sha256sum "$ctx/image-sqlite.so" | cut -d' ' -f1)" = "$sqlite_sha"
docker run "${opts[@]}" --entrypoint /usr/local/bin/rv "$image" --help
docker run "${opts[@]}" --entrypoint /usr/local/bin/rv-owner-supervisor "$image" --help
# The new bind mount is the sole writable area; no existing Docker volumes.
printf 'native OCI fixture\n' > "$fixture/fixture.txt"
sudo -n chown -R 65532:65532 "$fixture"
docker run "${opts[@]}" --entrypoint /usr/local/bin/rv --mount "type=bind,src=$fixture,dst=/state" "$image" -C /state init
docker run "${opts[@]}" --entrypoint /usr/local/bin/rv --mount "type=bind,src=$fixture,dst=/state" "$image" -C /state add fixture.txt
docker run "${opts[@]}" --entrypoint /usr/local/bin/rv --mount "type=bind,src=$fixture,dst=/state" -e GIT_AUTHOR_NAME=Fixture -e GIT_AUTHOR_EMAIL=fixture@example.invalid -e GIT_COMMITTER_NAME=Fixture -e GIT_COMMITTER_EMAIL=fixture@example.invalid "$image" -C /state commit -m native-oci
docker run "${opts[@]}" --entrypoint /usr/local/bin/rv --mount "type=bind,src=$fixture,dst=/state" "$image" -C /state log | grep -F native-oci
# Separate synthetic schema-6 initialization using the selected library.
openssl rand -hex 24 | docker run -i "${opts[@]}" --mount "type=bind,src=$fixture,dst=/state" --entrypoint /usr/local/bin/rv-instance-init "$image" --with-readme /state/instance fixture-instance fixture-owner fixture-repo
sudo -n chown -R "$(id -u):$(id -g)" "$fixture"
python3 - "$fixture/instance/forge/auth/auth.sqlite3" <<'SCHEMA'
import sqlite3,sys
with sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True) as db:
 assert db.execute("PRAGMA integrity_check").fetchone()==("ok",)
 assert db.execute("SELECT slug FROM repositories").fetchall()==[("fixture-repo",)]
 assert db.execute("SELECT username,role FROM users").fetchall()==[("fixture-owner","owner")]
SCHEMA
git --git-dir="$fixture/instance/forge/repos/fixture-repo.git" fsck --strict --full --no-dangling
test "$(git -C "$fixture" show HEAD:fixture.txt)" = 'native OCI fixture'
git -C "$fixture" fsck --strict --full --no-dangling
printf 'PASS local release-optimized %s OCI; 20 ELF; pinned SQLite3.55.0 loader+bytes+fresh schema; non-root network-none CLI; stock Git oracle. Packaging-only stage; native full owner rebind proof follows. No registry/deployment/physical phone.\n' "$arch"
# Same exact native image: separate bounded no-mutation cold ordinary
# migration and pristine LFS setup, then full default PID1 V2 entirely
# without in-namespace writable trust aliases or mount_setattr.
manifest_sha="$(sha256sum "$ctx/rootfs.RUNTIME-FILES.sha256" | cut -d' ' -f1)"
tests="$(dirname "$(realpath "$0")")"
: "${RV_SDK_PY:?}" "${RV_PINNED_GIT_LFS:?}"
test -x "$RV_SDK_PY" && test -x "$RV_PINNED_GIT_LFS"
# Separate source-only sealed test programs; no artifacts or images leave
# the disposable runner. Full V2 first actual handback, exact stopped
# native digest, fresh RO trust namespace, same PAT readback and second
# native digest/verified stop. Manual operator witnesses actual first stop.
printf '%s  %s\n' 6c06f70f9b695eb71adbc162a410f491ef43a4280901e84856575235088d04bc "$tests/owner-full-anchor-oci-rebind-r8.py" 941053bc0a72e1a4f107e15cf8257efd8e02b940463165be719f8e7fc674ca8c "$tests/anchor-full-rebind-client-r3.py" 64058d83a8558135873e69659b59f4da5353130f67c818d19416e07d6baca964 "$tests/anchor-full-client-r6.py" | sha256sum --strict -c -
sudo -n python3 -B "$tests/owner-full-anchor-oci-rebind-r8.py" "$image" "$manifest_sha" "$RV_SDK_PY" "$RV_PINNED_GIT_LFS" "$(sha256sum "$RV_PINNED_GIT_LFS" | cut -d' ' -f1)"

# Exact independent fresh bootstrap wrapper acceptance on same native image.
printf '%s  %s\n' 524841800a23bf0cbf8fb8b265e6ba2b8bc633c014dafc03c4cafdffa0550e98 "$tests/verify-fresh-bootstrap-oci-r2.py" 72a2fa5f68bddbb1eb3d4483d697c01ed357d4c857aa9da9107d2fa52a503fd6 "$tests/bootstrap-fresh-isolated-r3.sh" | sha256sum --strict -c -
: "${GITHUB_ACTIONS:?}" "${RUNNER_ENVIRONMENT:?}"
sudo -n env GITHUB_ACTIONS="$GITHUB_ACTIONS" RUNNER_ENVIRONMENT="$RUNNER_ENVIRONMENT" RUNNER_TEMP="$RUNNER_TEMP" python3 -B "$tests/verify-fresh-bootstrap-oci-r2.py" --disposable-ci "$image" "$manifest_sha"

# Only after complete verified rebind+digest gate. Local archive optional,
# never pushed or uploaded, disposable runner only. Default explicitly off.
case "${RV_LOCAL_EXPORT:-0}" in
 0) ;;
 1)
  printf '%s  %s\n' 95d6264301cd5862858800498f4d2d9c300aae267200da9e2e08771c07946ae1 "$tests/export-tested-image-v3.sh" c81d29c3b04553c50d8f02295fb20da0669b1833096f8022b593857a6988a05b "$tests/verify-saved-image-r1.py" | sha256sum --strict -c -
  bash "$tests/export-tested-image-v3.sh" "$image" "$arch" "$RV_RELEASE_VERSION" server "$manifest_sha" "$(sha256sum SOURCE-FILES.sha256 | cut -d' ' -f1)" "$RUNNER_TEMP/rv-dist-server-$arch"
  ;;
 *) exit 2;;
esac
