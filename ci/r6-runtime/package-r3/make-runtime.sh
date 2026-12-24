#!/bin/sh
# Build-stage and local QA only. Never installed to the runtime rootfs.
set -eu
test "$#" = 5
arch=$1
bins=$2
inventory=$3
out=$4
sqlite=$5
test -f "$sqlite" && test ! -L "$sqlite" && test "${sqlite##*/}" = libsqlite3.so.0
umask 022
case "$arch" in
  amd64) arch_label='Advanced Micro Devices X86-64'; multiarch=x86_64-linux-gnu; loader=/lib64/ld-linux-x86-64.so.2;;
  arm64) arch_label='AArch64'; multiarch=aarch64-linux-gnu; loader=/lib/ld-linux-aarch64.so.1;;
  *) exit 64;;
esac
test ! -e "$out"
mkdir -p "$out/usr/local/bin" "$out/usr/lib/$multiarch" "$out$(dirname "$loader")" "$out/etc/ssl/certs" \
  "$out/etc/rattlevcs" "$out/srv/rattlevcs" "$out/state"
chmod 0755 "$out" "$out/etc/rattlevcs" "$out/srv/rattlevcs" "$out/state"
tmp="$out/.build-pending"
work="$out/.build-seen"
queue="$out/.build-next"
names="$out/.build-bins"
details="$out/.build-readelf"
: >"$tmp"; : >"$work"; : >"$names"
audit() {
  test -f "$1" && test -s "$1" && test ! -L "$1"
  LC_ALL=C readelf -hW -lW -dW "$1" >"$details"
  test "$(sed -n 's/^ *Machine: *//p' "$details")" = "$arch_label"
  interp=$(sed -n 's/^.*Requesting program interpreter: \([^]]*\)].*$/\1/p' "$details")
  test -z "$interp" || test "$interp" = "$loader"
  if grep -Eq '\((RUNPATH|RPATH)\)' "$details"; then exit 65; fi
  sed -n 's/^.*(NEEDED).*\[\([^]]*\)\].*$/\1/p' "$details" >>"$tmp"
}
while IFS= read -r name; do
  test "$(printf '%s' "$name" | grep -Ec '^rv([a-z0-9-]{0,62})$')" = 1
  case "$name" in *qa*|*vector*|*python*|*qemu*) exit 65;; esac
  if grep -qxF "$name" "$names"; then exit 65; fi
  printf '%s\n' "$name" >>"$names"
  audit "$bins/$name"
  install -m 0755 "$bins/$name" "$out/usr/local/bin/$name"
done <"$inventory"
test "$(wc -l <"$inventory")" = "$(wc -l <"$names")"
test -x "$out/usr/local/bin/rv"
resolved=$(readlink -f "$loader")
audit "$resolved"
install -m 0755 "$resolved" "$out$loader"
# Read DT_NEEDED to a fixed point. Only explicitly audited SONAME families are
# accepted. No ldd, foreign code execution or filesystem-wide library copying.
: >"$queue"
while test -s "$tmp"; do
  mv "$tmp" "$queue"
  : >"$tmp"
  while IFS= read -r soname; do
    if grep -qxF "$soname" "$work"; then continue; fi
    if test "$soname" = "${loader##*/}"; then
      printf '%s\n' "$soname" >>"$work"
      continue
    fi
    test "$(printf '%s' "$soname" | grep -Ec '^lib(c|m|dl|rt|pthread|resolv|gcc_s|stdc\+\+|z|zstd|sqlite3|ssl|crypto)\.so\.[0-9]+(\.[0-9]+)*$')" = 1
    if test "$soname" = libsqlite3.so.0; then
      src=$sqlite
      test "$(LC_ALL=C readelf -dW "$src" | sed -n 's/^.*(SONAME).*\[\([^]]*\)\].*$/\1/p')" = libsqlite3.so.0
    else
      src=$(readlink -f "/usr/lib/$multiarch/$soname")
      test "${src%/*}" = "/usr/lib/$multiarch"
    fi
    printf '%s\n' "$soname" >>"$work"
    audit "$src"
    install -m 0644 "$src" "$out/usr/lib/$multiarch/$soname"
  done <"$queue"
done
cmp "$sqlite" "$out/usr/lib/$multiarch/libsqlite3.so.0"
test -s /etc/ssl/certs/ca-certificates.crt
install -m 0644 /etc/ssl/certs/ca-certificates.crt "$out/etc/ssl/certs/ca-certificates.crt"
rm -f -- "$tmp" "$work" "$queue" "$names" "$details"
(cd "$out" && find . -type f -print | LC_ALL=C sort | xargs sha256sum) > "$out.RUNTIME-FILES.sha256"
