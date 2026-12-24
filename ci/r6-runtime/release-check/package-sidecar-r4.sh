#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Separate, local-only release checker OCI package. Never extends core inventory.
# Usage: package-sidecar-r1.sh amd64|arm64 exact-unified-source exact-native-sidecar stable-version
set -euo pipefail
test "$#" = 4
arch="$1"; src="$(realpath "$2")"; binary="$(realpath "$3")"; release="$4"
: "${RUNNER_TEMP:?}" "${RV_EXPECTED_UNIFIED_MANIFEST_SHA256:?}"
[[ "$RV_EXPECTED_UNIFIED_MANIFEST_SHA256" =~ ^[a-f0-9]{64}$ ]]
test "$release" = 0.30.0
printf '%s  %s\n' "$RV_EXPECTED_UNIFIED_MANIFEST_SHA256" "$src/SOURCE-FILES.sha256" | sha256sum --strict -c -
(cd "$src";sha256sum --strict -c SOURCE-FILES.sha256 --quiet)
[[ "$release" =~ ^v?(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})\.(0|[1-9][0-9]{0,9})$ ]]
test "$(id -u)" != 0
test -f "$src/LICENSE" && test -f "$src/release-check/main.rs"
test "$(basename "$binary")" = rv-release-check && test -x "$binary"
command -v docker readelf dpkg-query openssl >/dev/null
test "$(docker info --format '{{.OSType}}')" = linux
case "$arch" in
 amd64) multi=x86_64-linux-gnu; mach='Advanced Micro Devices X86-64'; loader=/lib64/ld-linux-x86-64.so.2; native=x86_64;;
 arm64) multi=aarch64-linux-gnu; mach='AArch64'; loader=/lib/ld-linux-aarch64.so.1; native=aarch64;;
 *) exit 64;;
esac
test "$(uname -m)" = "$native"
ctx="$(mktemp -d "$RUNNER_TEMP/rv-sidecar-oci.XXXXXX")"
fixture="$(mktemp -d "$RUNNER_TEMP/rv-sidecar-status.XXXXXX")"
root="$ctx/rootfs"; doc="$root/usr/share/doc/rattlevcs-release-check"
iid="$ctx/image-id"; cid="$ctx/container-id"; qid="$ctx/query-id"
cleanup(){
 for idfile in "$qid" "$cid"; do
  if test -s "$idfile"; then docker rm -f "$(cat "$idfile")" >/dev/null || true; fi
 done
 if test -s "$iid"; then docker image rm "$(cat "$iid")" >/dev/null || true; fi
 sudo -n chown -R "$(id -u):$(id -g)" "$fixture"
 rm -rf -- "$ctx" "$fixture"
}
trap cleanup EXIT
mkdir -p "$root/usr/local/bin" "$root/usr/lib/$multi" "$root$(dirname "$loader")" "$root/etc/ssl/certs" "$root/run/rattlevcs-release-check" "$doc/system"
chmod 0755 "$root" "$root/run" "$root/run/rattlevcs-release-check"
pending="$ctx/pending"; seen="$ctx/seen"; details="$ctx/readelf"
: >"$pending"; : >"$seen"; : >"$doc/system/packages.unsorted"
# Architecture/closure inspection only, never ldd or foreign executable.
audit(){
 test -f "$1" && test -s "$1" && test ! -L "$1"
 LC_ALL=C readelf -hW -lW -dW "$1" >"$details"
 test "$(sed -n 's/^ *Machine: *//p' "$details")" = "$mach"
 local interp
 interp="$(sed -n 's/^.*Requesting program interpreter: \([^]]*\)].*$/\1/p' "$details")"
 test -z "$interp" || test "$interp" = "$loader"
 if grep -Eq '\((RUNPATH|RPATH)\)' "$details"; then exit 65; fi
 sed -n 's/^.*(NEEDED).*\[\([^]]*\)\].*$/\1/p' "$details" >>"$pending"
}
pkg_notice(){
 local path="$1" hit pkg name version own_arch
 hit="$(dpkg-query -S "$path" 2>/dev/null || true)"
 if test -z "$hit" && [[ "$path" == /usr/lib/* ]]; then hit="$(dpkg-query -S "${path#/usr}" 2>/dev/null || true)"; fi
 test "$(printf '%s\n' "$hit" | grep -c ': /')" = 1
 pkg="${hit%%: /*}"
 [[ "$pkg" =~ ^[a-z0-9][a-z0-9.+-]*(:[a-z0-9]+)?$ ]]
 own_arch="$(dpkg-query -W -f='${Architecture}' "$pkg")"
 test "$own_arch" = "$arch"
 name="${pkg%%:*}"; version="$(dpkg-query -W -f='${Version}' "$pkg")"
 test -s "/usr/share/doc/$name/copyright"
 install -m0644 "/usr/share/doc/$name/copyright" "$doc/system/$name.copyright"
 printf '%s:%s=%s\n' "$name" "$arch" "$version" >>"$doc/system/packages.unsorted"
 if [[ "$name" == libcurl4* ]]; then
  dpkg --compare-versions "$version" ge 7.85.0
  printf '%s:%s=%s\n' "$name" "$arch" "$version" >"$doc/system/libcurl.version"
 fi
}
audit "$binary"
grep -qF 'Requesting program interpreter: ' "$details"
grep -qF '[libcurl.so.4]' "$details"
install -m0755 "$binary" "$root/usr/local/bin/rv-release-check"
# A multiarch cross build must use the installed target libc, never x86 loader.
ldpath="$(readlink -f "/usr/lib/$multi/${loader##*/}")"
test "${ldpath%/*}" = "/usr/lib/$multi"
audit "$ldpath";pkg_notice "$ldpath";install -m0755 "$ldpath" "$root$loader"
while test -s "$pending"; do
 mv "$pending" "$ctx/next"; : >"$pending"
 while IFS= read -r soname; do
  if grep -qxF "$soname" "$seen"; then continue; fi
  printf '%s\n' "$soname" >>"$seen"
  if test "$soname" = "${loader##*/}"; then continue; fi
  # libcurl/OpenSSL/GSS/TLS packages only: separate audited SONAME closure.
  # An unexpected new dependency fails, never silently copies arbitrary files.
  [[ "$soname" =~ ^lib(c|m|dl|rt|pthread|resolv|gcc_s|stdc\+\+|curl|nghttp2|nghttp3|ngtcp2(_crypto_[a-z0-9]+)?|idn2|rtmp|ssh|ssh2|psl|ssl|crypto|gssapi_krb5|krb5|k5crypto|krb5support|com_err|keyutils|ldap(-[0-9.]+)?|lber(-[0-9.]+)?|sasl2|zstd|brotlidec|brotlicommon|z|gnutls|nettle|hogweed|gmp|tasn1|p11-kit|ffi|unistring|gcrypt|gpg-error|nsl|tirpc)\.so\.[0-9]+(\.[0-9]+)*$ ]]
  path="$(readlink -f "/usr/lib/$multi/$soname")"
  test "${path%/*}" = "/usr/lib/$multi"
  audit "$path";pkg_notice "$path"
  install -m0644 "$path" "$root/usr/lib/$multi/$soname"
 done <"$ctx/next"
done
test -s "$doc/system/libcurl.version"
test -s /etc/ssl/certs/ca-certificates.crt
openssl crl2pkcs7 -nocrl -certfile /etc/ssl/certs/ca-certificates.crt -out /dev/null
test -s /usr/share/doc/ca-certificates/copyright
install -m0644 /etc/ssl/certs/ca-certificates.crt "$root/etc/ssl/certs/ca-certificates.crt"
install -m0644 /usr/share/doc/ca-certificates/copyright "$doc/system/ca-certificates.copyright"
dpkg-query -W -f='${binary:Package}=${Version}\n' ca-certificates >>"$doc/system/packages.unsorted"
printf 'hosts: files dns\n' >"$root/etc/nsswitch.conf"
sort -u "$doc/system/packages.unsorted" >"$doc/system/packages.txt";rm "$doc/system/packages.unsorted"
install -m0644 "$src/LICENSE" "$doc/PROJECT-LICENSE"
(cd "$src";sha256sum release-check/main.rs release-check/status.rs release-check/json.rs release-check/Cargo.toml) >"$doc/SOURCE-FILES.sha256"
install -m0644 "$src/SOURCE-FILES.sha256" "$doc/UNIFIED-SOURCE-FILES.sha256"
printf '%s\n' "$release" >"$doc/CANDIDATE-VERSION"
test "$(find "$root/usr/local/bin" -type f | wc -l)" = 1
test -z "$(find "$root" -type l -print)"
test -z "$(find "$root" -type f \( -name sh -o -name bash -o -name 'python*' -o -name git -o -name '*qemu*' -o -name rattle \) -print)"
(cd "$root";find . -type f -print | LC_ALL=C sort | xargs sha256sum) >"$ctx/rootfs.sha256"
install -m0644 "$ctx/rootfs.sha256" "$doc/NATIVE-RUNTIME-FILES.sha256"
(cd "$root";sha256sum --strict -c usr/share/doc/rattlevcs-release-check/NATIVE-RUNTIME-FILES.sha256 --quiet)
cat >"$ctx/Dockerfile" <<'DOCKER'
FROM scratch
COPY --chown=0:0 rootfs/ /
USER 65532:65532
WORKDIR /
ENV HOME=/no-home PATH=/usr/local/bin SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/rv-release-check"]
DOCKER
docker build --platform "linux/$arch" --network=none --pull=false --no-cache --iidfile "$iid" "$ctx"
image="$(cat "$iid")"
test "$(docker image inspect --format '{{.Architecture}} {{.Config.User}}' "$image")" = "$arch 65532:65532"
test "$(docker image inspect --format '{{len .Config.ExposedPorts}} {{len .Config.Volumes}}' "$image")" = '0 0'
opt=(--pull=never --network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=64)
# Direct metadata query must fail closed on network-none (never print tag).
set +e
query="$(timeout --kill-after=3s 20s docker run --rm --cidfile "$qid" "${opt[@]}" "$image" --query)"
rc=$?
set -e
test "$rc" = 1 && test -z "$query"
rm -f "$qid"
# Run actual stable version daily loop: solely new status-volume is writable.
chmod 700 "$fixture";sudo -n chown 65532:65532 "$fixture"
docker run -d --cidfile "$cid" "${opt[@]}" --mount "type=bind,src=$fixture,dst=/run/rattlevcs-release-check" "$image" >/dev/null
container="$(cat "$cid")"
for i in $(seq 1 25); do
 if sudo -n test -s "$fixture/release.status"; then break; fi
 test "$(docker inspect --format '{{.State.Running}}' "$container")" = true
 sleep 1
done
# Read exact status through root-only host fixture operator; no secrets.
sudo -n cat "$fixture/release.status" >"$ctx/status"
python3 - "$ctx/status" "$release" <<'PY'
import os,sys,time
from pathlib import Path
lines=Path(sys.argv[1]).read_text().splitlines()
assert len(lines)==4 and lines[:2]==['RV-RELEASE-1',sys.argv[2]] and lines[3]=='-'
assert abs(int(lines[2])-int(time.time()))<=60
PY
docker stop --time 5 "$container" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$container")" = 0
printf 'PASS %s local sidecar OCI native network-none query+daily status+SIGTERM; version %s; no external HTTPS, no registry, no Forge volumes.\n' "$arch" "$release"

# Additional actual successful/negative HTTPS proof on this exact packed local image.
RV_SOURCE="$src" RV_EXPECTED_UNIFIED_MANIFEST_SHA256="$RV_EXPECTED_UNIFIED_MANIFEST_SHA256" bash "$(dirname "$(realpath "$0")")/run-packaged-release-https-r1.sh" "$image" "$ctx/rootfs.sha256" "$release"

# Only after all actual native HTTPS positive and negative checks succeeded.
# Optional Docker archive export stays on this isolated runner and is never
# published by this helper. The source manifest includes the full candidate.
case "${RV_LOCAL_EXPORT:-0}" in
 0) ;;
 1)
  release_dir="$(dirname "$(realpath "$0")")/../production-future"
  bash "$release_dir/export-tested-image-v3.sh" "$image" "$arch" "$release" release-check \
    "$(sha256sum "$ctx/rootfs.sha256" | cut -d' ' -f1)" "$RV_EXPECTED_UNIFIED_MANIFEST_SHA256" "$RUNNER_TEMP/rv-dist-release-check-$arch"
  ;;
 *) exit 2;;
esac
(cd "$src";sha256sum --strict -c SOURCE-FILES.sha256 --quiet)
